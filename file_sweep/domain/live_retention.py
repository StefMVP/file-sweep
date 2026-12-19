"""Pure fail-closed retention rules for live-protected workspace state, job artifacts, and legacy UI mods."""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, assert_never

from ..ports.protocols import (
    FilesystemPort,
    LiveStatePort,
    ProcessPort,
    SizeMeasurePort,
)
from .config import LiveRetentionPolicy, age_cutoff
from .safety import SafetyEvaluator
from .types import (
    ByteMeasure,
    LiveRetentionCandidate,
    LiveRetentionKeepReason,
    LiveRetentionRuleKind,
    LiveStateStatus,
    MeasureSource,
)

DAY = 86400
HOUR = 3600

WORKSPACE_DIR_RE = re.compile(r"^(sp[a-z0-9]+)$")
WORKSPACE_FILE_RE = re.compile(r"^(sp[a-z0-9]+)\.(?:lock|lead|md|wake\.json|wake\.lock)$")


@dataclass(frozen=True)
class KeptLiveRetentionItem:
    rule_kind: LiveRetentionRuleKind
    path: Path
    reason: LiveRetentionKeepReason
    target_id: str = ""


@dataclass
class LiveRetentionScan:
    candidates: list[LiveRetentionCandidate] = field(default_factory=list)
    kept: list[KeptLiveRetentionItem] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _subtree_mtime_and_bytes(subdir: Path, *, now: float, fs: FilesystemPort) -> tuple[float, int]:
    """Return (newest_mtime, total_bytes) across a directory tree; fail-closed to `now` on OSError."""
    try:
        newest_mtime = fs.lstat(subdir).mtime
    except OSError:
        return now, 0
    total_bytes = 0
    stack = [subdir]
    while stack:
        cur = stack.pop()
        try:
            cur_st = fs.lstat(cur)
            if cur_st.mtime > newest_mtime:
                newest_mtime = cur_st.mtime
            entries = fs.scandir_entries(cur)
        except OSError:
            newest_mtime = now
            continue
        for fpath, fst in entries:
            if fst.mtime > newest_mtime:
                newest_mtime = fst.mtime
            if fst.is_symlink:
                continue
            if fst.is_dir:
                stack.append(fpath)
                continue
            if fst.is_reg:
                total_bytes += fst.size
    return newest_mtime, total_bytes


def _collect_mod_refs(node: Any, out: set[str]) -> None:
    if isinstance(node, dict):
        raw_mod = node.get("mod")
        if isinstance(raw_mod, str) and raw_mod.strip():
            out.add(raw_mod.strip())
        for value in node.values():
            _collect_mod_refs(value, out)
    elif isinstance(node, list):
        for item in node:
            _collect_mod_refs(item, out)


def scan_layout_mod_references(
    layouts_root: Path,
    fs: FilesystemPort,
) -> tuple[frozenset[str], list[str]]:
    """Read all layout JSON files under `layouts_root` and return referenced mod names; fail closed on any error."""
    refs: set[str] = set()
    errors: list[str] = []
    if fs.is_symlink(layouts_root) or not fs.is_dir(layouts_root) or fs.resolve(layouts_root) != layouts_root:
        errors.append(f"Layouts root missing or unreadable (fail-closed): {layouts_root}")
        return frozenset(), errors

    stack = [layouts_root]
    while stack:
        cur = stack.pop()
        try:
            entries = fs.scandir_entries(cur)
        except OSError as exc:
            errors.append(f"Layouts scan error at {cur} (fail-closed): {exc}")
            continue
        for entry_path, st in entries:
            if st.is_symlink:
                continue
            if st.is_dir:
                stack.append(entry_path)
                continue
            if not st.is_reg or entry_path.suffix.lower() != ".json":
                continue
            try:
                data = json.loads(fs.read_text(entry_path))
            except (OSError, ValueError) as exc:
                errors.append(f"Layout JSON unreadable at {entry_path} (fail-closed): {exc}")
                continue
            _collect_mod_refs(data, refs)

    return frozenset(refs), errors


def _measure_entry(
    path: Path,
    *,
    approx_bytes: int,
    measure_bytes: bool,
    sizer: SizeMeasurePort | None,
) -> ByteMeasure:
    if measure_bytes and sizer is not None:
        return sizer.measure(path)
    return ByteMeasure(approx_bytes, approx_bytes, MeasureSource.STAT)


def _scan_workspace_state(
    root: Path,
    *,
    grace_hours: float,
    spaces_cmd: tuple[str, ...],
    terminals_cmd: tuple[str, ...],
    state_port: LiveStatePort,
    guard: SafetyEvaluator,
    fs: FilesystemPort,
    proc: ProcessPort,
    sizer: SizeMeasurePort | None,
    now: float,
    mounts: tuple[Path, ...],
    measure_bytes: bool,
    result: LiveRetentionScan,
) -> None:
    if fs.is_symlink(root) or not fs.is_dir(root) or fs.resolve(root) != root:
        return
    if not spaces_cmd:
        result.errors.append("Live workspace command not configured (fail-closed)")
        return

    ws_state = state_port.live_workspace_state(spaces_cmd, terminals_cmd)
    match ws_state.status:
        case LiveStateStatus.UNREACHABLE:
            result.errors.append(f"Live workspace state unreachable (fail-closed): {ws_state.error}")
            return
        case LiveStateStatus.AVAILABLE:
            pass
        case _ as unreachable:
            assert_never(unreachable)

    grace_hours = age_cutoff("workspace_state_grace_hours", grace_hours, floor=1)
    cutoff = now - grace_hours * HOUR
    busy = proc.busy_entry_names(root)

    try:
        entries = sorted(fs.iterdir(root), key=lambda p: p.name)
    except OSError as exc:
        result.errors.append(f"{root}: {exc}")
        return

    for entry in entries:
        if fs.is_symlink(entry):
            continue
        try:
            st = fs.lstat(entry)
        except OSError:
            continue
        if st.is_dir:
            match_obj = WORKSPACE_DIR_RE.fullmatch(entry.name)
        elif st.is_reg:
            match_obj = WORKSPACE_FILE_RE.fullmatch(entry.name)
        else:
            continue
        if match_obj is None:
            continue

        space_id = match_obj.group(1)
        ep = fs.resolve(entry)
        if space_id in ws_state.live_space_ids or any(
            cwd == ep or cwd.is_relative_to(ep) for cwd in ws_state.live_terminal_cwds
        ):
            result.kept.append(
                KeptLiveRetentionItem(
                    rule_kind=LiveRetentionRuleKind.ORPHANED_WORKSPACE_STATE,
                    path=ep,
                    reason=LiveRetentionKeepReason.LIVE_WORKSPACE,
                    target_id=space_id,
                )
            )
            continue

        if st.is_dir:
            newest_mtime, approx_bytes = _subtree_mtime_and_bytes(ep, now=now, fs=fs)
        else:
            newest_mtime, approx_bytes = st.mtime, st.size

        if not (newest_mtime < cutoff):
            result.kept.append(
                KeptLiveRetentionItem(
                    rule_kind=LiveRetentionRuleKind.ORPHANED_WORKSPACE_STATE,
                    path=ep,
                    reason=LiveRetentionKeepReason.WITHIN_GRACE_PERIOD,
                    target_id=space_id,
                )
            )
            continue

        if entry.name in busy or any(m.is_relative_to(ep) for m in mounts) or not guard.check_safe_to_delete(ep).is_safe:
            result.kept.append(
                KeptLiveRetentionItem(
                    rule_kind=LiveRetentionRuleKind.ORPHANED_WORKSPACE_STATE,
                    path=ep,
                    reason=LiveRetentionKeepReason.UNSAFE_PATH,
                    target_id=space_id,
                )
            )
            continue

        age_h = round(max(0.0, (now - newest_mtime) / HOUR), 1)
        result.candidates.append(
            LiveRetentionCandidate(
                rule_kind=LiveRetentionRuleKind.ORPHANED_WORKSPACE_STATE,
                path=ep,
                root=root,
                is_dir=st.is_dir,
                target_id=space_id,
                age_hours=age_h,
                reason=f"orphaned workspace state for dead space {space_id} older than {grace_hours:g}h",
                bytes_measure=_measure_entry(ep, approx_bytes=approx_bytes, measure_bytes=measure_bytes, sizer=sizer),
            )
        )


def _scan_job_artifacts(
    root: Path,
    *,
    db_path: Path | None,
    ttl_days: float,
    state_port: LiveStatePort,
    guard: SafetyEvaluator,
    fs: FilesystemPort,
    proc: ProcessPort,
    sizer: SizeMeasurePort | None,
    now: float,
    mounts: tuple[Path, ...],
    measure_bytes: bool,
    result: LiveRetentionScan,
) -> None:
    if fs.is_symlink(root) or not fs.is_dir(root) or fs.resolve(root) != root:
        return
    if db_path is None:
        result.errors.append("Job state DB path not configured (fail-closed)")
        return

    job_state = state_port.live_job_state(db_path)
    match job_state.status:
        case LiveStateStatus.UNREACHABLE:
            result.errors.append(f"Job state DB unreachable (fail-closed): {job_state.error}")
            return
        case LiveStateStatus.AVAILABLE:
            pass
        case _ as unreachable:
            assert_never(unreachable)

    ttl_days = age_cutoff("job_artifacts_days", ttl_days, floor=1)
    cutoff = now - ttl_days * DAY
    busy = proc.busy_entry_names(root)

    try:
        entries = sorted(fs.iterdir(root), key=lambda p: p.name)
    except OSError as exc:
        result.errors.append(f"{root}: {exc}")
        return

    for entry in entries:
        if entry.name.startswith(".") or fs.is_symlink(entry):
            continue
        try:
            st = fs.lstat(entry)
        except OSError:
            continue
        if not (st.is_dir or st.is_reg):
            continue

        job_id = entry.name
        ep = fs.resolve(entry)
        if job_id in job_state.active_job_ids:
            result.kept.append(
                KeptLiveRetentionItem(
                    rule_kind=LiveRetentionRuleKind.AGED_JOB_ARTIFACT,
                    path=ep,
                    reason=LiveRetentionKeepReason.ACTIVE_JOB,
                    target_id=job_id,
                )
            )
            continue

        if st.is_dir:
            newest_mtime, approx_bytes = _subtree_mtime_and_bytes(ep, now=now, fs=fs)
        else:
            newest_mtime, approx_bytes = st.mtime, st.size

        if not (newest_mtime < cutoff):
            result.kept.append(
                KeptLiveRetentionItem(
                    rule_kind=LiveRetentionRuleKind.AGED_JOB_ARTIFACT,
                    path=ep,
                    reason=LiveRetentionKeepReason.WITHIN_GRACE_PERIOD,
                    target_id=job_id,
                )
            )
            continue

        if entry.name in busy or any(m.is_relative_to(ep) for m in mounts) or not guard.check_safe_to_delete(ep).is_safe:
            result.kept.append(
                KeptLiveRetentionItem(
                    rule_kind=LiveRetentionRuleKind.AGED_JOB_ARTIFACT,
                    path=ep,
                    reason=LiveRetentionKeepReason.UNSAFE_PATH,
                    target_id=job_id,
                )
            )
            continue

        age_h = round(max(0.0, (now - newest_mtime) / HOUR), 1)
        result.candidates.append(
            LiveRetentionCandidate(
                rule_kind=LiveRetentionRuleKind.AGED_JOB_ARTIFACT,
                path=ep,
                root=root,
                is_dir=st.is_dir,
                target_id=job_id,
                age_hours=age_h,
                reason=f"job artifact older than {ttl_days:g}d and not active in job DB",
                bytes_measure=_measure_entry(ep, approx_bytes=approx_bytes, measure_bytes=measure_bytes, sizer=sizer),
            )
        )


def _scan_legacy_mods(
    mods_root: Path,
    *,
    layouts_root: Path | None,
    prefixes: tuple[str, ...],
    guard: SafetyEvaluator,
    fs: FilesystemPort,
    proc: ProcessPort,
    sizer: SizeMeasurePort | None,
    now: float,
    mounts: tuple[Path, ...],
    measure_bytes: bool,
    result: LiveRetentionScan,
) -> None:
    if fs.is_symlink(mods_root) or not fs.is_dir(mods_root) or fs.resolve(mods_root) != mods_root:
        return
    if not prefixes:
        return
    if layouts_root is None:
        result.errors.append("Layouts root not configured (fail-closed)")
        return

    referenced_mods, layout_errors = scan_layout_mod_references(layouts_root, fs)
    if layout_errors:
        result.errors.extend(layout_errors)
        return

    busy = proc.busy_entry_names(mods_root)
    try:
        entries = sorted(fs.iterdir(mods_root), key=lambda p: p.name)
    except OSError as exc:
        result.errors.append(f"{mods_root}: {exc}")
        return

    for entry in entries:
        if fs.is_symlink(entry):
            continue
        if not entry.name.startswith(prefixes):
            continue
        try:
            st = fs.lstat(entry)
        except OSError:
            continue
        if not st.is_dir:
            continue

        ep = fs.resolve(entry)
        if entry.name in referenced_mods:
            result.kept.append(
                KeptLiveRetentionItem(
                    rule_kind=LiveRetentionRuleKind.UNREFERENCED_MOD,
                    path=ep,
                    reason=LiveRetentionKeepReason.REFERENCED_IN_LAYOUT,
                    target_id=entry.name,
                )
            )
            continue

        if entry.name in busy or any(m.is_relative_to(ep) for m in mounts) or not guard.check_safe_to_delete(ep).is_safe:
            result.kept.append(
                KeptLiveRetentionItem(
                    rule_kind=LiveRetentionRuleKind.UNREFERENCED_MOD,
                    path=ep,
                    reason=LiveRetentionKeepReason.UNSAFE_PATH,
                    target_id=entry.name,
                )
            )
            continue

        newest_mtime, approx_bytes = _subtree_mtime_and_bytes(ep, now=now, fs=fs)
        age_h = round(max(0.0, (now - newest_mtime) / HOUR), 1)
        result.candidates.append(
            LiveRetentionCandidate(
                rule_kind=LiveRetentionRuleKind.UNREFERENCED_MOD,
                path=ep,
                root=mods_root,
                is_dir=True,
                target_id=entry.name,
                age_hours=age_h,
                reason="legacy mod directory not referenced in any layout JSON",
                bytes_measure=_measure_entry(ep, approx_bytes=approx_bytes, measure_bytes=measure_bytes, sizer=sizer),
            )
        )


PATH_TARGETED_RULES = frozenset({LiveRetentionRuleKind.IDLE_JOB_CACHE, LiveRetentionRuleKind.IDLE_CACHE_SCRATCH})


def _idle_subtree(top: Path, *, cutoff: float, fs: FilesystemPort) -> tuple[int, float] | None:
    """Return (regular-file bytes, newest mtime) when every entry under `top` is older than `cutoff`, else None.

    Stops at the first fresh entry, so active caches cost little; any OSError counts as fresh (fail-closed).
    """
    total = 0
    newest = 0.0
    stack = [top]
    while stack:
        cur = stack.pop()
        try:
            cur_mtime = fs.lstat(cur).mtime
            if not (cur_mtime < cutoff):
                return None
            newest = max(newest, cur_mtime)
            entries = fs.scandir_entries(cur)
        except OSError:
            return None
        for fpath, fst in entries:
            if not (fst.mtime < cutoff):
                return None
            newest = max(newest, fst.mtime)
            if fst.is_dir and not fst.is_symlink:
                stack.append(fpath)
            elif fst.is_reg:
                total += fst.size
    return total, newest


def _child_dirs(parent: Path, target: Path | None, fs: FilesystemPort, result: LiveRetentionScan) -> list[Path]:
    """Non-symlink child directories of `parent`, limited to those on the path to `target` when one is given."""
    try:
        names = sorted(fs.iterdir(parent), key=lambda p: p.name)
    except OSError as exc:
        result.errors.append(f"{parent}: {exc}")
        return []
    out = []
    for entry in names:
        if fs.is_symlink(entry):
            continue
        try:
            if not fs.lstat(entry).is_dir:
                continue
        except OSError:
            continue
        if target is None or target == entry or target.is_relative_to(entry):
            out.append(entry)
    return out


def _consider_idle_dir(
    rule_kind: LiveRetentionRuleKind,
    entry: Path,
    *,
    root: Path,
    label: str,
    busy: frozenset[str],
    cutoff: float,
    reason: str,
    guard: SafetyEvaluator,
    fs: FilesystemPort,
    sizer: SizeMeasurePort | None,
    now: float,
    mounts: tuple[Path, ...],
    measure_bytes: bool,
    result: LiveRetentionScan,
) -> bool:
    """Append a candidate or kept item for `entry`; return True when it became a candidate.

    `entry` qualifies only when no process uses it, no mount is inside it, its whole subtree is older than
    `cutoff`, and the safety guard agrees.
    """
    if entry.name in busy or any(m == entry or m.is_relative_to(entry) for m in mounts):
        result.kept.append(KeptLiveRetentionItem(rule_kind, entry, LiveRetentionKeepReason.UNSAFE_PATH, label))
        return False
    idle = _idle_subtree(entry, cutoff=cutoff, fs=fs)
    if idle is None:
        result.kept.append(KeptLiveRetentionItem(rule_kind, entry, LiveRetentionKeepReason.WITHIN_GRACE_PERIOD, label))
        return False
    if not guard.check_safe_to_delete(entry).is_safe:
        result.kept.append(KeptLiveRetentionItem(rule_kind, entry, LiveRetentionKeepReason.UNSAFE_PATH, label))
        return False
    idle_bytes, newest = idle
    result.candidates.append(
        LiveRetentionCandidate(
            rule_kind=rule_kind,
            path=entry,
            root=root,
            is_dir=True,
            target_id=label,
            age_hours=round(max(0.0, (now - newest) / HOUR), 1),
            reason=reason,
            bytes_measure=_measure_entry(entry, approx_bytes=idle_bytes, measure_bytes=measure_bytes, sizer=sizer),
        )
    )
    return True


def _scan_job_cache_root(
    root: Path,
    *,
    idle_hours: float,
    target: Path | None,
    guard: SafetyEvaluator,
    fs: FilesystemPort,
    proc: ProcessPort,
    sizer: SizeMeasurePort | None,
    now: float,
    mounts: tuple[Path, ...],
    measure_bytes: bool,
    result: LiveRetentionScan,
) -> None:
    """Each child dir of `root` (one job cache, e.g. fleet-git/<repo>) and each `<child>/runs/*` worktree is a
    candidate once its whole subtree is idle past the cutoff, no process uses it, and the safety guard agrees."""
    if fs.is_symlink(root) or not fs.is_dir(root) or fs.resolve(root) != root:
        return
    idle_hours = age_cutoff("job_cache_idle_hours", idle_hours, floor=1)
    common = {
        "root": root,
        "cutoff": now - idle_hours * HOUR,
        "reason": f"job cache idle longer than {idle_hours:g}h and not in use",
        "guard": guard,
        "fs": fs,
        "sizer": sizer,
        "now": now,
        "mounts": mounts,
        "measure_bytes": measure_bytes,
        "result": result,
    }
    rule = LiveRetentionRuleKind.IDLE_JOB_CACHE
    root_busy = proc.busy_entry_names(root)

    for slug in _child_dirs(root, target, fs, result):
        if target is not None and target != slug and not target.is_relative_to(slug / "runs"):
            continue
        if (target is None or target == slug) and _consider_idle_dir(rule, slug, label=slug.name, busy=root_busy, **common):
            continue
        runs = slug / "runs"
        if target == slug or fs.is_symlink(runs) or not fs.is_dir(runs):
            continue
        runs_busy = proc.busy_entry_names(runs)
        for run in _child_dirs(runs, target, fs, result):
            _consider_idle_dir(rule, run, label=f"{slug.name}/{run.name}", busy=runs_busy, **common)


def _scan_cache_scratch_root(
    root: Path,
    *,
    days: float,
    keep: tuple[str, ...],
    owned_roots: tuple[Path, ...],
    target: Path | None,
    guard: SafetyEvaluator,
    fs: FilesystemPort,
    proc: ProcessPort,
    sizer: SizeMeasurePort | None,
    now: float,
    mounts: tuple[Path, ...],
    measure_bytes: bool,
    result: LiveRetentionScan,
) -> None:
    """Each direct child dir of a cache root (ad hoc build targets, venvs, eval stages) is a candidate once its
    whole subtree is idle past `days`. Hidden names, `keep` globs, and folders that hold another rule's root stay."""
    if fs.is_symlink(root) or not fs.is_dir(root) or fs.resolve(root) != root:
        return
    days = age_cutoff("cache_scratch_days", days, floor=7)
    busy = proc.busy_entry_names(root)
    for entry in _child_dirs(root, target, fs, result):
        if target is not None and target != entry:
            continue
        if entry.name.startswith(".") or any(fnmatch.fnmatchcase(entry.name, pattern) for pattern in keep):
            continue
        if any(owned == entry or owned.is_relative_to(entry) for owned in owned_roots):
            continue
        _consider_idle_dir(
            LiveRetentionRuleKind.IDLE_CACHE_SCRATCH,
            entry,
            root=root,
            label=entry.name,
            busy=busy,
            cutoff=now - days * DAY,
            reason=f"cache scratch folder unchanged for {days:g}d and not in use",
            guard=guard,
            fs=fs,
            sizer=sizer,
            now=now,
            mounts=mounts,
            measure_bytes=measure_bytes,
            result=result,
        )


def scan_live_retention(
    policy: LiveRetentionPolicy,
    *,
    state_port: LiveStatePort,
    guard: SafetyEvaluator,
    fs: FilesystemPort,
    proc: ProcessPort,
    sizer: SizeMeasurePort | None,
    now: float,
    measure_bytes: bool = False,
    rule_filter: LiveRetentionRuleKind | None = None,
    target: Path | None = None,
) -> LiveRetentionScan:
    """Scan configured live-protected targets; fail closed whenever live state, DB, or layouts are unreachable."""
    result = LiveRetentionScan()
    if not policy.enabled:
        return result

    mounts = proc.mounts()
    rules = (rule_filter,) if rule_filter is not None else tuple(LiveRetentionRuleKind)

    for rule in rules:
        match rule:
            case LiveRetentionRuleKind.ORPHANED_WORKSPACE_STATE:
                if policy.workspace_state_root is not None:
                    _scan_workspace_state(
                        policy.workspace_state_root,
                        grace_hours=policy.workspace_state_grace_hours,
                        spaces_cmd=policy.workspace_live_cmd,
                        terminals_cmd=policy.workspace_terminals_cmd,
                        state_port=state_port,
                        guard=guard,
                        fs=fs,
                        proc=proc,
                        sizer=sizer,
                        now=now,
                        mounts=mounts,
                        measure_bytes=measure_bytes,
                        result=result,
                    )
            case LiveRetentionRuleKind.AGED_JOB_ARTIFACT:
                if policy.job_artifacts_root is not None:
                    _scan_job_artifacts(
                        policy.job_artifacts_root,
                        db_path=policy.job_state_db,
                        ttl_days=policy.job_artifacts_days,
                        state_port=state_port,
                        guard=guard,
                        fs=fs,
                        proc=proc,
                        sizer=sizer,
                        now=now,
                        mounts=mounts,
                        measure_bytes=measure_bytes,
                        result=result,
                    )
            case LiveRetentionRuleKind.UNREFERENCED_MOD:
                if policy.mods_root is not None:
                    _scan_legacy_mods(
                        policy.mods_root,
                        layouts_root=policy.layouts_root,
                        prefixes=policy.legacy_mod_prefixes,
                        guard=guard,
                        fs=fs,
                        proc=proc,
                        sizer=sizer,
                        now=now,
                        mounts=mounts,
                        measure_bytes=measure_bytes,
                        result=result,
                    )
            case LiveRetentionRuleKind.IDLE_JOB_CACHE:
                for cache_root in policy.job_cache_roots:
                    if target is not None and not target.is_relative_to(cache_root):
                        continue
                    _scan_job_cache_root(
                        cache_root,
                        idle_hours=policy.job_cache_idle_hours,
                        target=target,
                        guard=guard,
                        fs=fs,
                        proc=proc,
                        sizer=sizer,
                        now=now,
                        mounts=mounts,
                        measure_bytes=measure_bytes,
                        result=result,
                    )
            case LiveRetentionRuleKind.IDLE_CACHE_SCRATCH:
                owned_roots = tuple(r for r in policy.allowed_roots() if r not in policy.cache_scratch_roots)
                for scratch_root in policy.cache_scratch_roots:
                    if target is not None and not target.is_relative_to(scratch_root):
                        continue
                    _scan_cache_scratch_root(
                        scratch_root,
                        days=policy.cache_scratch_days,
                        keep=policy.cache_scratch_keep,
                        owned_roots=owned_roots,
                        target=target,
                        guard=guard,
                        fs=fs,
                        proc=proc,
                        sizer=sizer,
                        now=now,
                        mounts=mounts,
                        measure_bytes=measure_bytes,
                        result=result,
                    )
            case _ as unreachable:
                assert_never(unreachable)

    return result
