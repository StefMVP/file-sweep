"""file-sweep CLI composition root wiring concrete adapters to the pure cleanup engine."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import shutil
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from .adapters.clock import SystemClock
from .adapters.config_io import load_config, write_default_config
from .adapters.docker import DockerCliAdapter
from .adapters.filesystem import LocalFilesystem, LocalProcessInspector, LocalSizeMeasurer
from .adapters.git import GitCliAdapter
from .adapters.hooks import SubprocessHookRunner, load_site_provider
from .adapters.inventory import build_inventory, child_usage, path_times, time_label
from .adapters.ledger import SqliteSweepLedger
from .adapters.live_state import CliSqliteLiveStateAdapter
from .adapters.microsandbox import MicrosandboxCliAdapter
from .adapters.pins import FileAndHttpPinStore
from .domain.config import SweepConfig, age_cutoff
from .domain.engine import CleanupEngine, EnginePorts
from .domain.live_retention import child_states, scan_live_retention
from .domain.retention import scan_report_retention
from .domain.safety import SafetyEvaluator
from .domain.tmp_sweep import TmpSweepResult, format_summary, sweep_tmp_entries
from .domain.types import (
    ActionOutcome,
    CandidateKind,
    ChildState,
    DockerCacheCandidate,
    ExecutionRecord,
    HookStatus,
    LiveRetentionRuleKind,
    MeasureSource,
    ProviderKind,
    RunMode,
)
from .ports.protocols import FilesystemPort


def default_ports() -> EnginePorts:
    return EnginePorts(
        clock=SystemClock(),
        fs=LocalFilesystem(),
        proc=LocalProcessInspector(),
        sizer=LocalSizeMeasurer(),
        git=GitCliAdapter(),
        docker=DockerCliAdapter(),
        snapshots=MicrosandboxCliAdapter(),
        pins=FileAndHttpPinStore(),
        live_state=CliSqliteLiveStateAdapter(),
    )


def _fmt_bytes(n: int) -> str:
    val = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{n} B"


def _free_space_changes(fs: FilesystemPort, before: dict[int, tuple[str, int]]) -> list[dict[str, Any]]:
    after = fs.fs_free_points(Path(path) for path, _ in before.values())
    return [
        {
            "path": path,
            "before_bytes": old,
            "after_bytes": after[fsid][1],
            "change_bytes": after[fsid][1] - old,
        }
        for fsid, (path, old) in before.items()
        if fsid in after
    ]


def _print_changes(changes: list[dict[str, Any]]) -> None:
    for change in changes:
        delta = change["change_bytes"]
        print(f"  Observed free-space change on {change['path']}  {'+' if delta >= 0 else '-'}{_fmt_bytes(abs(delta))}")


def _record_tmp(ledger: SqliteSweepLedger, run_id: int, result: TmpSweepResult) -> None:
    action = ActionOutcome.WOULD_DELETE.value if result.dry_run else ActionOutcome.DELETED.value
    for group in result.groups():
        ledger.record_event(
            run_id=run_id,
            provider=ProviderKind.TMP.value,
            kind=CandidateKind.TMP_STALE.value,
            path=f"{result.root}/{group['pattern']}",
            action=action,
            reason=f"{group['count']} entries",
            apparent_bytes=int(group["bytes"]),
            exclusive_bytes=0,
        )


def cmd_init(args: argparse.Namespace) -> int:
    path = write_default_config(Path(args.config) if args.config else None, force=args.force)
    if args.json:
        print(json.dumps({"ok": True, "config": str(path)}))
    else:
        print(f"Config ready: {path}")
    return 0


def audit_payload(args: argparse.Namespace) -> dict[str, Any]:
    home = Path.home().resolve()
    cfg = load_config(
        Path(args.config) if args.config else None,
        root_override=Path(args.under) if args.under else None,
        idle_hours_override=args.idle_hours,
        home=home,
    )
    ports = default_ports()
    engine = CleanupEngine(ports)
    allowed = cfg.roots if args.under else cfg.all_allowed_roots(home=home)
    guard = SafetyEvaluator(
        allowed_roots=allowed,
        live_link_dirs=cfg.live_link_dirs,
        fs=ports.fs,
        proc=ports.proc,
    )
    with SqliteSweepLedger(cfg.state_dir / "ledger.db") as ledger:
        scan = engine.scan(
            cfg,
            guard,
            home=home,
            measure_bytes=True,
            cache=None if args.no_cache else ledger,
            include_system_providers=args.under is None,
        )

    ranked = sorted(
        scan.candidates,
        key=lambda c: (
            c.bytes_measure.exclusive_bytes if c.bytes_measure else 0,
            c.bytes_measure.apparent_bytes if c.bytes_measure else 0,
            c.age_hours,
        ),
        reverse=True,
    )
    total_excl = sum(c.bytes_measure.exclusive_bytes for c in ranked if c.bytes_measure)
    total_app = sum(c.bytes_measure.apparent_bytes for c in ranked if c.bytes_measure)
    top = ranked[: args.limit]
    timestamps = path_times(c.path for c in top)
    return {
        "unknown_reclaimable_candidates": sum(
            c.kind is not CandidateKind.BRANCH_MERGED
            and (c.bytes_measure is None or c.bytes_measure.source in (MeasureSource.DU, MeasureSource.NONE))
            for c in ranked
        ),
        "roots": [str(r) for r in cfg.roots],
        "retention_policy": {
            "scratch_dumps": {
                "days": cfg.cache_retention.dump_days,
                "enabled": bool(cfg.cache_retention.dump_roots and args.under is None),
            },
            "base_snapshots": {
                "days": cfg.cache_retention.snapshot_days,
                "enabled": bool(cfg.cache_retention.snapshot_groups and args.under is None),
            },
            "reports": {
                "days": cfg.report_retention.days,
                "enabled": bool(cfg.report_retention.roots and args.under is None),
            },
            "live_retention": {
                "enabled": bool(cfg.live_retention.enabled and args.under is None),
                "workspace_state_grace_hours": cfg.live_retention.workspace_state_grace_hours,
                "job_artifacts_days": cfg.live_retention.job_artifacts_days,
                "scratch_roots": [{"path": str(s.path), "days": s.days} for s in cfg.live_retention.scratch_roots],
            },
        },
        "idle_hours": cfg.worktree.idle_hours,
        "candidates": len(ranked),
        "reclaimable_exclusive_bytes": total_excl,
        "reclaimable_apparent_bytes": total_app,
        "filesystem_size_basis": "Per-path GNU du apparent bytes and estimated Btrfs exclusive extent bytes.",
        "kept": scan.kept.to_dict(),
        "errors": list(scan.errors),
        "top": [
            {
                "provider": c.provider.value,
                "kind": c.kind.value,
                "path": str(c.path),
                "branch": c.branch_name,
                "age_hours": c.age_hours,
                "exclusive_bytes": c.bytes_measure.exclusive_bytes if c.bytes_measure else 0,
                "apparent_bytes": c.bytes_measure.apparent_bytes if c.bytes_measure else 0,
                "reason": c.reason,
                "size_basis": c.bytes_measure.source.value if c.bytes_measure else "unknown",
                "timestamps": timestamps.get(str(c.path)),
                **({"age_filtered": c.age_filtered} if isinstance(c, DockerCacheCandidate) else {}),
            }
            for c in top
        ],
    }


def _display_item_bytes(item: dict[str, Any]) -> int:
    return int(item["exclusive_bytes"]) if item["size_basis"] == MeasureSource.BTRFS.value else int(item["apparent_bytes"])


def cmd_audit(args: argparse.Namespace) -> int:
    payload = audit_payload(args)
    kept = payload["kept"]
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"AUDIT ({kept['repos']} repos, idle >= {payload['idle_hours']:g}h, cache_hits={kept['cache_hits']}): "
            f"{payload['candidates']} candidates, ~{_fmt_bytes(payload['reclaimable_exclusive_bytes'])} estimated exclusive extent bytes "
            f"({_fmt_bytes(payload['reclaimable_apparent_bytes'])} apparent, {payload['unknown_reclaimable_candidates']} unknown) | "
            f"kept(dirty={kept['dirty']}, unpushed={kept['unpushed']}, landed_with_ignored={kept['landed_with_ignored']}, active={kept['active']})"
        )
        for item in payload["top"]:
            label = f"{item['path']} [{item['branch']}]" if item["branch"] else item["path"]
            print(f"  {_fmt_bytes(_display_item_bytes(item)):>10}  {item['kind']:18}  {label} ({item['reason']})")
            print(f"    {time_label(item['timestamps'] or {})}")
    return 1 if payload["errors"] else 0


def cmd_site(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config) if args.config else None)
    provider = load_site_provider(cfg.site_module)
    if provider is None:
        raise SystemExit("No local storage policy provider is installed.")
    return int(provider["main"](args.site_args or ["--help"]))


def scan_payload(args: argparse.Namespace, cfg: SweepConfig, *, use_site: bool) -> dict[str, Any]:
    root = Path(args.under).expanduser() if args.under else Path.home()
    try:
        provider = load_site_provider(cfg.site_module) if use_site and args.under is None else None
        sizes = provider["disk_inventory"](args.refresh) if provider else build_inventory(root, cfg.state_dir, args.refresh)
        usage = shutil.disk_usage(root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
    sizes["timestamps"] = path_times(path for group in ("folders", "files") for _, path in sizes[group])
    sizes["timestamps_measured_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
    sizes["size_basis"] = "allocated_blocks_with_possible_overlap"
    return {"inventory": sizes, "disk": usage._asdict(), "audit": audit_payload(args)}


def cmd_report(args: argparse.Namespace) -> int:
    from .report import cleanup_priorities, scan_report_body, write_report

    cfg = load_config(Path(args.config) if args.config else None)
    data = scan_payload(args, cfg, use_site=False)
    updated = datetime.now().timestamp()
    output = Path(args.output).expanduser() if args.output else cfg.state_dir / "report.html"
    priorities = cleanup_priorities(data["audit"], updated)
    write_report(
        output,
        title="File Sweep",
        updated=updated,
        links=[("#overview", "Disk usage"), ("#cleanup-priorities", "Cleanup priorities")],
        body=scan_report_body(data, priorities),
    )
    if args.json:
        print(json.dumps(dict(data, report=str(output), updated=updated, cleanup_priorities=priorities), indent=2))
    else:
        print(output)
    return int(bool(data["audit"]["errors"]))


def cmd_scan(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config) if args.config else None)
    data = scan_payload(args, cfg, use_site=True)
    sizes, audit = data["inventory"], data["audit"]
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        stamp = datetime.fromtimestamp(sizes["measured_at"]).astimezone().isoformat(timespec="seconds")
        source = "saved" if sizes["cached"] else "fresh"
        print(f"{_fmt_bytes(data['disk']['free'])} free | {source} inventory of {sizes['root']} at {stamp}")
        print(
            f"Entries >= {_fmt_bytes(sizes['min_bytes'])} | {sizes['error_count']} scan diagnostics | folder sizes include children"
        )
        for group in ("folders", "files"):
            print(f"Largest {group}")
            for size, path in sizes[group][: args.limit]:
                print(f"  {_fmt_bytes(size):>10}  {path}")
                print(f"    {time_label(sizes['timestamps'].get(path, {}))}")
        print(
            f"Live cleanup estimate: {_fmt_bytes(audit['reclaimable_exclusive_bytes'])} exclusive "
            f"({_fmt_bytes(audit['reclaimable_apparent_bytes'])} apparent) across {audit['candidates']} candidates "
            f"| {audit['unknown_reclaimable_candidates']} unknown"
        )
        for item in audit["top"]:
            print(f"  {_fmt_bytes(_display_item_bytes(item)):>10}  {item['kind']}  {item['path']}")
            print(f"    {time_label(item['timestamps'] or {})}")
        _print_errors(sizes["errors"] + audit["errors"])
    return int(bool(audit["errors"]))


MAX_PRINTED_ERRORS = 5


def _print_errors(errors: list[str]) -> None:
    """Print a bounded error list so one broken tree cannot flood the output; --json keeps every error."""
    for error in errors[:MAX_PRINTED_ERRORS]:
        print(f"  {error}")
    if len(errors) > MAX_PRINTED_ERRORS:
        print(f"  ... {len(errors) - MAX_PRINTED_ERRORS} more errors (use --json for all)")


def children_payload(args: argparse.Namespace) -> dict[str, Any]:
    home = Path.home().resolve()
    cfg = load_config(Path(args.config) if args.config else None, home=home)
    parent = Path(args.path).expanduser().resolve(strict=True)
    policy = cfg.live_retention
    rule: LiveRetentionRuleKind | None = None
    if parent in policy.scratch_paths():
        rule = LiveRetentionRuleKind.IDLE_CACHE_SCRATCH
    elif parent in policy.job_cache_roots:
        rule = LiveRetentionRuleKind.IDLE_JOB_CACHE
    states: dict[Path, tuple[ChildState, str]] = {}
    errors: list[str] = []
    if rule is not None:
        ports = default_ports()
        guard = SafetyEvaluator(
            allowed_roots=cfg.all_allowed_roots(home=home), live_link_dirs=cfg.live_link_dirs, fs=ports.fs, proc=ports.proc
        )
        scan = scan_live_retention(
            policy,
            state_port=ports.live_state,
            guard=guard,
            fs=ports.fs,
            proc=ports.proc,
            sizer=None,
            now=ports.clock.now(),
            rule_filter=rule,
        )
        states, errors = child_states(parent, scan), list(scan.errors)
    usage, du_errors = child_usage(parent)
    rows = []
    for path, size, mtime in sorted(usage, key=lambda row: row[1], reverse=True):
        state, reason = states.get(path, (ChildState.NO_RULE, "no age rule covers this folder"))
        rows.append(
            {
                "path": str(path),
                "apparent_bytes": size,
                "newest_write": datetime.fromtimestamp(mtime).astimezone().isoformat(timespec="seconds"),
                "state": state.value,
                "reason": reason,
            }
        )
    return {"path": str(parent), "rule": rule.value if rule else None, "children": rows, "errors": errors + du_errors}


def cmd_children(args: argparse.Namespace) -> int:
    payload = children_payload(args)
    if args.json:
        print(json.dumps(payload, indent=2))
        return int(bool(payload["errors"]))
    total = sum(row["apparent_bytes"] for row in payload["children"])
    print(f"{payload['path']}: {_fmt_bytes(total)} in {len(payload['children'])} entries | rule: {payload['rule'] or 'none'}")
    print(f"  {'SIZE':>10}  {'LAST WRITE':<10}  {'STATE':<7}  NAME: REASON")
    for row in payload["children"]:
        name = Path(row["path"]).name
        print(
            f"  {_fmt_bytes(row['apparent_bytes']):>10}  {row['newest_write'][:10]}  {row['state']:<7}  {name}: {row['reason']}"
        )
    _print_errors(payload["errors"])
    return int(bool(payload["errors"]))


def _merge_tmp_payload(results: list[TmpSweepResult], changes: list[dict[str, Any]]) -> dict[str, Any]:
    primary = results[0].to_dict()
    if len(results) == 1:
        return dict(primary, free_space_changes=changes)
    kept: dict[str, int] = {}
    errors: list[str] = []
    groups: list[dict[str, Any]] = []
    for res in results:
        for reason, count in res.kept_by_reason().items():
            kept[reason] = kept.get(reason, 0) + count
        errors.extend(f"{e.path}: {e.reason}" for e in res.errors)
        groups.extend(dict(g) for g in res.groups())
    groups.sort(key=lambda row: (int(row["bytes"]), int(row["inodes"]), int(row["count"])), reverse=True)
    return {
        **primary,
        "removed": sum(len(r.removed) for r in results),
        "inodes": sum(r.inodes_removed for r in results),
        "bytes": sum(sum(e.bytes for e in r.removed) for r in results),
        "kept": dict(sorted(kept.items())),
        "errors": errors,
        "groups": groups,
        "roots": [r.to_dict() for r in results],
        "free_space_changes": changes,
    }


@contextlib.contextmanager
def _sweep_run_lock(state_dir: Path) -> Iterator[bool]:
    """Acquire an exclusive non-blocking cleanup lock in state_dir; yield True if acquired, False if busy."""
    state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = state_dir / "sweep.lock"
    fh = lock_path.open("a+", encoding="utf-8")
    try:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    finally:
        fh.close()


def _emit_busy_skip(as_json: bool) -> int:
    payload = {"skipped": True, "reason": "another file-sweep cleanup is already running"}
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"SKIPPED: {payload['reason']}")
    return 0


def cmd_tmp(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config) if args.config else None)
    roots = (Path(args.root),) if args.root else cfg.tmp.all_roots()
    age = age_cutoff("age_hours", args.age_hours) if args.age_hours is not None else cfg.tmp.age_hours
    lock_ctx: contextlib.AbstractContextManager[bool] = (
        contextlib.nullcontext(True) if args.dry_run else _sweep_run_lock(cfg.state_dir)
    )
    with lock_ctx as acquired:
        if not acquired:
            return _emit_busy_skip(args.json)
        return _run_cmd_tmp(args, cfg, roots, age)


def _run_cmd_tmp(args: argparse.Namespace, cfg: SweepConfig, roots: tuple[Path, ...], age: float) -> int:
    fs = LocalFilesystem()
    proc = LocalProcessInspector()
    clock = SystemClock()
    before = fs.fs_free_points(roots) if not args.dry_run else {}
    results: list[TmpSweepResult] = []
    for idx, root in enumerate(roots):
        # Pressure thresholds are calibrated for tmpfs (tmp_root); extra disk roots use the baseline age cutoff.
        pressure = None if (args.no_pressure or idx > 0) else cfg.tmp.pressure
        results.append(
            sweep_tmp_entries(
                root,
                fs=fs,
                proc=proc,
                clock=clock,
                age_hours=age,
                dry_run=args.dry_run,
                extra_protected_names=cfg.tmp.extra_protected_names,
                inner_prune_globs=cfg.tmp.inner_prune_globs,
                pressure_policy=pressure,
            )
        )
    changes = _free_space_changes(fs, before)
    with SqliteSweepLedger(cfg.state_dir / "ledger.db") as ledger:
        run_id = ledger.start_run(
            mode=RunMode.TMP_DRY_RUN if args.dry_run else RunMode.TMP_CLEAN,
            root=",".join(str(r.root) for r in results),
        )
        for res in results:
            _record_tmp(ledger, run_id, res)
        freed = sum(e.bytes for r in results for e in r.removed)
        ledger.finish_run(
            run_id,
            items_cleaned=sum(len(r.removed) for r in results),
            apparent_bytes=freed,
            exclusive_bytes=0,
            free_space_changes=changes,
        )
    if args.json:
        print(json.dumps(_merge_tmp_payload(results, changes), indent=2))
    else:
        for res in results:
            print("\n".join(format_summary(res, limit=args.limit)))
        _print_changes(changes)
    return 1 if any(r.errors for r in results) else 0


def cmd_clean(args: argparse.Namespace) -> int:
    home = Path.home().resolve()
    cfg = load_config(
        Path(args.config) if args.config else None,
        root_override=Path(args.under) if args.under else None,
        idle_hours_override=args.idle_hours,
        home=home,
    )
    floor_gib = (
        age_cutoff("if_free_below_gib", args.if_free_below_gib) if args.if_free_below_gib is not None else cfg.min_free_gib
    )
    lock_ctx: contextlib.AbstractContextManager[bool] = (
        contextlib.nullcontext(True) if args.dry_run else _sweep_run_lock(cfg.state_dir)
    )
    with lock_ctx as acquired:
        if not acquired:
            return _emit_busy_skip(args.json)
        return _run_cmd_clean(args, cfg, home, floor_gib)


def _run_cmd_clean(args: argparse.Namespace, cfg: SweepConfig, home: Path, floor_gib: float | None) -> int:
    if floor_gib is not None:
        check_target = Path(args.under).expanduser() if args.under else home
        free_gib = shutil.disk_usage(check_target).free / (1024**3)
        if free_gib >= floor_gib:
            payload = {
                "skipped": True,
                "reason": f"free space {free_gib:.1f} GiB >= floor {floor_gib:.1f} GiB",
                "free_gib": round(free_gib, 1),
            }
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"SKIPPED: {payload['reason']}")
            return 0

    ports = default_ports()
    engine = CleanupEngine(ports)
    hook_runner = SubprocessHookRunner()
    allowed = cfg.roots if args.under else cfg.all_allowed_roots(home=home)
    guard = SafetyEvaluator(
        allowed_roots=allowed,
        live_link_dirs=cfg.live_link_dirs,
        fs=ports.fs,
        proc=ports.proc,
    )

    outcomes: list[ExecutionRecord] = []
    errors: list[str] = []
    tmp_results: list[TmpSweepResult] = []

    with SqliteSweepLedger(cfg.state_dir / "ledger.db") as ledger:
        cache = None if args.no_cache else ledger
        scan = engine.scan(
            cfg,
            guard,
            home=home,
            measure_bytes=args.measure,
            cache=cache,
            include_system_providers=args.under is None,
        )
        errors.extend(scan.errors)
        run_id = ledger.start_run(
            mode=RunMode.DRY_RUN if args.dry_run else RunMode.CLEAN,
            root=",".join(str(r) for r in cfg.roots),
        )
        observed_paths: list[Path] = [*cfg.roots]
        if args.under is None:
            observed_paths.extend(
                [
                    home,
                    *cfg.tmp.all_roots(),
                    *cfg.sessions.roots,
                    *cfg.cache_retention.dump_roots,
                    *cfg.report_retention.roots,
                    *cfg.live_retention.allowed_roots(),
                    *cfg.cache_retention.allowed_snapshot_roots(home=home),
                ]
            )
            docker_root = ports.docker.root_dir() if cfg.docker.enabled else None
            if docker_root is not None:
                observed_paths.append(docker_root)
        before = ports.fs.fs_free_points(observed_paths) if not args.dry_run else {}

        for cand in scan.candidates:
            rec = engine.execute(
                cand,
                guard,
                config=cfg,
                home=home,
                dry_run=args.dry_run,
                cache=cache,
                measure_bytes=args.measure,
            )
            outcomes.append(rec)
            ledger.record_event(
                run_id=run_id,
                provider=rec.provider.value,
                kind=rec.kind.value,
                path=rec.path,
                action=rec.action.value,
                reason=rec.reason,
                apparent_bytes=rec.apparent_bytes,
                exclusive_bytes=rec.exclusive_bytes,
                duration_ms=rec.duration_ms,
            )
            if rec.action is ActionOutcome.ERROR:
                errors.append(f"{rec.path}: {rec.reason}")

        if cfg.tmp.enabled and args.under is None:
            for idx, troot in enumerate(cfg.tmp.all_roots()):
                res = sweep_tmp_entries(
                    troot,
                    fs=ports.fs,
                    proc=ports.proc,
                    clock=ports.clock,
                    age_hours=cfg.tmp.age_hours,
                    dry_run=args.dry_run,
                    extra_protected_names=cfg.tmp.extra_protected_names,
                    inner_prune_globs=cfg.tmp.inner_prune_globs,
                    pressure_policy=cfg.tmp.pressure if idx == 0 else None,
                )
                tmp_results.append(res)
                _record_tmp(ledger, run_id, res)
                errors.extend(f"{e.path}: {e.reason}" for e in res.errors)

        hook_outcomes = hook_runner.run(cfg.external_hooks, dry_run=args.dry_run) if args.under is None else []
        cleaned = [o for o in outcomes if o.action in (ActionOutcome.DELETED, ActionOutcome.WOULD_DELETE)]
        excl_freed = sum(o.exclusive_bytes for o in cleaned)
        app_freed = sum(o.apparent_bytes for o in cleaned)
        tmp_removed_count = sum(len(r.removed) for r in tmp_results)
        app_freed += sum(e.bytes for r in tmp_results for e in r.removed)
        changes = _free_space_changes(ports.fs, before)
        if not args.dry_run and args.under is None and cfg.alert_free_gib is not None:
            free_after_gib = shutil.disk_usage(home).free / (1024**3)
            if free_after_gib < cfg.alert_free_gib:
                errors.append(
                    f"free space {free_after_gib:.1f} GiB < alert_free_gib {cfg.alert_free_gib:.1f} GiB after cleanup"
                )
        ledger.finish_run(
            run_id,
            items_cleaned=len(cleaned) + tmp_removed_count,
            apparent_bytes=app_freed,
            exclusive_bytes=excl_freed,
            free_space_changes=changes,
        )

    by_kind: dict[str, int] = {}
    for rec in cleaned:
        by_kind[rec.kind.value] = by_kind.get(rec.kind.value, 0) + 1
    if tmp_removed_count:
        by_kind[CandidateKind.TMP_STALE.value] = tmp_removed_count

    kept = scan.kept.to_dict()
    hooks_dicts = [h.to_dict() for h in hook_outcomes]
    tmp_payload = _merge_tmp_payload(tmp_results, []) if tmp_results else None
    if tmp_payload is not None:
        tmp_payload.pop("free_space_changes", None)
    payload = {
        "dry_run": args.dry_run,
        "idle_hours": cfg.worktree.idle_hours,
        "roots": [str(r) for r in cfg.roots],
        "cleaned": len(cleaned),
        "by_kind": by_kind,
        "estimated_exclusive_bytes": excl_freed,
        "size_estimates_are_physical": False,
        "filesystem_size_basis": "Per-path GNU du apparent bytes and estimated Btrfs exclusive extent bytes.",
        "free_space_changes": changes,
        "exclusive_bytes_freed": excl_freed,
        "apparent_bytes_freed": app_freed,
        "kept": kept,
        "hooks": hooks_dicts,
        "tmp": tmp_payload,
        "errors": errors,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        verb = "DRY RUN" if args.dry_run else "CLEANED"
        kinds = ", ".join(f"{k}={v}" for k, v in sorted(by_kind.items())) or "nothing to clean"
        print(
            f"{verb} ({kept['repos']} repos, idle >= {cfg.worktree.idle_hours:g}h, cache_hits={kept['cache_hits']}): "
            f"{kinds} | estimated exclusive extent bytes ~{_fmt_bytes(excl_freed)} ({_fmt_bytes(app_freed)} apparent) | "
            f"kept(dirty={kept['dirty']}, unpushed={kept['unpushed']}, landed_with_ignored={kept['landed_with_ignored']}, active={kept['active']})"
        )
        _print_changes(changes)
        for res in tmp_results:
            print("\n".join(format_summary(res, limit=15)))
    hooks_failed = any(h.status in (HookStatus.FAILED, HookStatus.ERROR) for h in hook_outcomes)
    return 1 if errors or hooks_failed else 0


def cmd_reports(args: argparse.Namespace) -> int:
    home = Path.home().resolve()
    cfg = load_config(Path(args.config) if args.config else None, home=home)
    days = age_cutoff("days", args.days, floor=1) if args.days is not None else cfg.report_retention.days
    dry_run = not args.apply
    ports = default_ports()
    engine = CleanupEngine(ports)
    guard = SafetyEvaluator(
        allowed_roots=cfg.report_retention.roots,
        live_link_dirs=cfg.live_link_dirs,
        fs=ports.fs,
        proc=ports.proc,
    )
    scan = scan_report_retention(
        cfg.report_retention.roots,
        retention_days=days,
        vault_roots=cfg.report_retention.vault_roots,
        pins_path=cfg.report_retention.pins_path,
        pins_url=cfg.report_retention.pins_url,
        saved_path=cfg.report_retention.saved_path,
        saved_url=cfg.report_retention.saved_url,
        guard=guard,
        fs=ports.fs,
        proc=ports.proc,
        git=ports.git,
        pin_store=ports.pins,
        sizer=ports.sizer,
        now=ports.clock.now(),
        home=home,
        measure_bytes=args.measure,
    )
    before = ports.fs.fs_free_points(cfg.report_retention.roots) if not dry_run else {}
    outcomes: list[ExecutionRecord] = []
    errors = list(scan.errors)

    with SqliteSweepLedger(cfg.state_dir / "ledger.db") as ledger:
        run_id = ledger.start_run(
            mode=RunMode.REPORTS_DRY_RUN if dry_run else RunMode.REPORTS_CLEAN,
            root=",".join(str(r) for r in cfg.report_retention.roots),
        )
        for cand in scan.candidates:
            rec = engine.execute(cand, guard, config=cfg, home=home, dry_run=dry_run, measure_bytes=args.measure)
            outcomes.append(rec)
            ledger.record_event(
                run_id=run_id,
                provider=rec.provider.value,
                kind=rec.kind.value,
                path=rec.path,
                action=rec.action.value,
                reason=rec.reason,
                apparent_bytes=rec.apparent_bytes,
                exclusive_bytes=rec.exclusive_bytes,
                duration_ms=rec.duration_ms,
            )
            if rec.action is ActionOutcome.ERROR:
                errors.append(f"{rec.path}: {rec.reason}")
        cleaned = [o for o in outcomes if o.action in (ActionOutcome.DELETED, ActionOutcome.WOULD_DELETE)]
        app_freed = sum(o.apparent_bytes for o in cleaned)
        excl_freed = sum(o.exclusive_bytes for o in cleaned)
        changes = _free_space_changes(ports.fs, before)
        ledger.finish_run(
            run_id,
            items_cleaned=len(cleaned),
            apparent_bytes=app_freed,
            exclusive_bytes=excl_freed,
            free_space_changes=changes,
        )

    payload = {
        "dry_run": dry_run,
        "retention_days": days,
        "roots": [str(r) for r in cfg.report_retention.roots],
        "vault_roots": [str(r) for r in cfg.report_retention.vault_roots],
        "pins_path": str(cfg.report_retention.pins_path) if cfg.report_retention.pins_path else None,
        "saved_path": str(cfg.report_retention.saved_path) if cfg.report_retention.saved_path else None,
        "protected_count": scan.protected_count,
        "protected_bytes": scan.protected_bytes,
        "recent_count": scan.recent_count,
        "candidate_count": scan.candidate_count,
        "candidate_bytes": scan.candidate_bytes,
        "cleaned_count": len(cleaned),
        "apparent_bytes_freed": app_freed,
        "exclusive_bytes_freed": excl_freed,
        "free_space_changes": changes,
        "protected": [p.to_dict() for p in scan.protected],
        "outcomes": [o.to_dict() for o in outcomes],
        "errors": errors,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        verb = "DRY RUN" if dry_run else "CLEANED"
        print(
            f"REPORTS {verb} (retention >= {days:g}d): "
            f"{len(cleaned)} expired ({_fmt_bytes(app_freed)} apparent, {_fmt_bytes(excl_freed)} exclusive) | "
            f"PROTECTED {scan.protected_count} items ({_fmt_bytes(scan.protected_bytes)}) | "
            f"recent {scan.recent_count}"
        )
        for p in scan.protected:
            print(f"  PROTECTED  {_fmt_bytes(p.apparent_bytes):>10}  {p.path} ({', '.join(p.reasons)})")
        for rec in outcomes:
            print(f"  {rec.action.value.upper():12}  {_fmt_bytes(rec.apparent_bytes):>10}  {rec.path}")
        _print_changes(changes)
    return 1 if errors else 0


def cmd_stats(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config) if args.config else None)
    with SqliteSweepLedger(cfg.state_dir / "ledger.db") as ledger:
        st = ledger.stats(days=args.days)
    if args.json:
        print(json.dumps(st, indent=2))
    else:
        print(
            f"STATS (last {st['window_days']}d): {st['clean_runs']} runs, {st['items_cleaned']} items, "
            f"{_fmt_bytes(st['exclusive_bytes_freed'])} estimated extent bytes ({_fmt_bytes(st['apparent_bytes_freed'])} recorded candidate bytes, {st['legacy_size_runs']} legacy size runs), "
            f"cached_entries={st['cache_entries']}"
        )
        for receipt in st["free_space_receipts"]:
            _print_changes(receipt["filesystems"])
        for row in st["by_provider"]:
            shown = int(row["exclusive_bytes"]) or int(row["apparent_bytes"])
            print(f"  {row['provider']}/{row['kind']}: {row['count']} items, {_fmt_bytes(shown)} estimated")
        for tip in st["suggestions"]:
            print(f"  TIP: {tip}")
    return 0


def cmd_drives(args: argparse.Namespace) -> int:
    usage = shutil.disk_usage(Path.home())
    payload = {
        "path": str(Path.home()),
        "total_bytes": usage.total,
        "used_bytes": usage.used,
        "free_bytes": usage.free,
        "used_percent": round((usage.used / usage.total) * 100.0, 1) if usage.total else 0.0,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"{payload['path']}: {_fmt_bytes(usage.used)} / {_fmt_bytes(usage.total)} "
            f"({payload['used_percent']}% used, {_fmt_bytes(usage.free)} free)"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    sub_common = argparse.ArgumentParser(add_help=False)
    sub_common.add_argument("--config", dest="sub_config", default=None, help="Path to config.toml")
    sub_common.add_argument("--json", dest="sub_json", action="store_true", default=False, help="Emit JSON output")

    ap = argparse.ArgumentParser(prog="file-sweep", description="Safety-first disk auditor and cleaner for Linux")
    ap.add_argument("--config", default=None, help="Path to config.toml (default: ~/.config/file-sweep/config.toml)")
    ap.add_argument("--json", action="store_true", default=False, help="Emit JSON output")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", parents=[sub_common], help="Write default config.toml")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(fn=cmd_init)

    p_audit = sub.add_parser(
        "audit",
        parents=[sub_common],
        help="Rank reclaimable space by estimated exclusive extent bytes without deleting",
    )
    p_audit.add_argument("--under", default=None, help="Limit scope to a single root path")
    p_audit.add_argument("--idle-hours", type=float, default=None, help="Override idle cutoff (default 24h)")
    p_audit.add_argument("--no-cache", action="store_true", help="Bypass SQLite stat/repo cache")
    p_audit.add_argument("--limit", type=int, default=20)
    p_audit.set_defaults(fn=cmd_audit)

    p_site = sub.add_parser("site", help="Run installed site-specific storage policies and reports")
    p_site.add_argument("site_args", nargs=argparse.REMAINDER)
    p_site.set_defaults(fn=cmd_site, sub_config=None, sub_json=False)

    p_scan = sub.add_parser(
        "scan",
        parents=[sub_common],
        help="Show disk space, largest folders and files, and a live cleanup audit",
    )
    p_scan.add_argument("--under", help="Scope both inventory and audit to a directory (default inventory: home)")
    p_scan.add_argument("--refresh", action="store_true", help="Rebuild the inventory even if less than 24 hours old")
    p_scan.add_argument("--limit", type=int, choices=range(1, 21), default=5, metavar="1..20")
    p_scan.set_defaults(fn=cmd_scan, idle_hours=None, no_cache=False)

    p_children = sub.add_parser(
        "children",
        parents=[sub_common],
        help="List each direct child of a folder with size, newest write, and what the cleanup rules decide",
    )
    p_children.add_argument("path", help="Folder to list, for example ~/.cache or ~/.local/share")
    p_children.set_defaults(fn=cmd_children)

    p_report = sub.add_parser("report", parents=[sub_common], help="Write a self-contained HTML disk report")
    p_report.add_argument("--under", help="Scope both inventory and audit to a directory")
    p_report.add_argument("--output", help="HTML destination (default: report.html in the state directory)")
    p_report.add_argument("--refresh", action="store_true", help="Rebuild the inventory")
    p_report.set_defaults(fn=cmd_report, idle_hours=None, no_cache=False, limit=20)

    p_clean = sub.add_parser(
        "clean",
        parents=[sub_common],
        help="Safely clean idle landed worktrees, orphans, branches, and build caches",
    )
    p_clean.add_argument("--under", default=None, help="Limit scope to a single root path")
    p_clean.add_argument("--idle-hours", type=float, default=None, help="Override idle cutoff (default 24h)")
    p_clean.add_argument("--dry-run", action="store_true", help="Preview removals without deleting")
    p_clean.add_argument("--no-cache", action="store_true", help="Bypass SQLite stat/repo cache")
    p_clean.add_argument(
        "--no-measure", dest="measure", action="store_false", default=True, help="Skip byte accounting for speed"
    )
    p_clean.add_argument("--if-free-below-gib", type=float, default=None, help="Only run if free space is below this GiB floor")
    p_clean.set_defaults(fn=cmd_clean)

    p_tmp = sub.add_parser(
        "tmp",
        parents=[sub_common],
        help="Remove stale temp entries owned by you, with tmpfs byte/inode pressure relief (default /tmp)",
    )
    p_tmp.add_argument("--root", default=None, help="Temp root (default: tmp_root from config, /tmp)")
    p_tmp.add_argument("--age-hours", type=float, default=None, help="Age cutoff (default: tmp_age_hours from config, 24h)")
    p_tmp.add_argument("--dry-run", action="store_true", help="Preview removals without deleting")
    p_tmp.add_argument(
        "--no-pressure", action="store_true", help="Disable tmpfs byte/inode pressure tightening (use fixed age cutoff only)"
    )
    p_tmp.add_argument("--limit", type=int, default=30, help="Max name patterns in the summary")
    p_tmp.set_defaults(fn=cmd_tmp)

    p_reports = sub.add_parser("reports", parents=[sub_common], help="Preview or apply protected report retention")
    p_reports.add_argument("--days", type=float, default=None, help="Retention cutoff in days (default: report_retention_days)")
    rep_mode = p_reports.add_mutually_exclusive_group()
    rep_mode.add_argument("--dry-run", action="store_true", help="Preview removals without deleting (default)")
    rep_mode.add_argument("--apply", action="store_true", help="Delete expired unprotected reports")
    p_reports.add_argument(
        "--no-measure", dest="measure", action="store_false", default=True, help="Skip du/btrfs byte accounting"
    )
    p_reports.set_defaults(fn=cmd_reports)

    p_stats = sub.add_parser("stats", parents=[sub_common], help="Show 30-day ledger totals, top hogs, and suggestions")
    p_stats.add_argument("--days", type=int, default=30)
    p_stats.set_defaults(fn=cmd_stats)

    p_drv = sub.add_parser("drives", parents=[sub_common], help="Show live home filesystem free space")
    p_drv.set_defaults(fn=cmd_drives)

    args = ap.parse_args(argv)
    args.config = args.sub_config or args.config
    args.json = bool(args.json or args.sub_json)
    return int(args.fn(args))


if __name__ == "__main__":
    raise SystemExit(main())
