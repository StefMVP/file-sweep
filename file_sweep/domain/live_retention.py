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
from .config import CACHEDIR_TAG, CACHEDIR_TAG_SIGNATURE, LiveRetentionPolicy, ScratchRootPolicy, age_cutoff
from .safety import SafetyEvaluator
from .types import (
    ByteMeasure,
    ChildState,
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


@dataclass(frozen=True)
class _ScanContext:
    """Ports and settings shared by every idle-tree decision in one scan."""

    guard: SafetyEvaluator
    fs: FilesystemPort
    sizer: SizeMeasurePort | None
    now: float
    mounts: tuple[Path, ...]
    measure_bytes: bool
    result: LiveRetentionScan


def _idle_subtree(top: Path, *, cutoff: float, fs: FilesystemPort) -> tuple[int, float] | None:
    """Return (regular-file bytes, newest mtime) when every entry under `top` is older than `cutoff`, else None.

    `top` may be a folder or a regular file. Stops at the first fresh entry, so active caches cost little;
    any OSError counts as fresh (fail-closed).
    """
    try:
        top_st = fs.lstat(top)
    except OSError:
        return None
    if not (top_st.mtime < cutoff):
        return None
    if top_st.is_reg:
        return top_st.size, top_st.mtime
    total = 0
    newest = top_st.mtime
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


def _consider_idle_entry(
    rule_kind: LiveRetentionRuleKind,
    entry: Path,
    *,
    root: Path,
    label: str,
    busy: frozenset[str],
    cutoff: float,
    reason: str,
    ctx: _ScanContext,
) -> bool:
    """Record exactly one outcome for `entry` (candidate or kept with a reason); return True for a candidate.

    `entry` qualifies only when no process uses it, no mount is inside it, its whole subtree is older than
    `cutoff`, and the safety guard agrees.
    """
    result = ctx.result

    def keep(why: LiveRetentionKeepReason) -> bool:
        result.kept.append(KeptLiveRetentionItem(rule_kind, entry, why, label))
        return False

    if entry.name in busy or any(m == entry or m.is_relative_to(entry) for m in ctx.mounts):
        return keep(LiveRetentionKeepReason.UNSAFE_PATH)
    idle = _idle_subtree(entry, cutoff=cutoff, fs=ctx.fs)
    if idle is None:
        return keep(LiveRetentionKeepReason.WITHIN_GRACE_PERIOD)
    if not ctx.guard.check_safe_to_delete(entry).is_safe:
        return keep(LiveRetentionKeepReason.UNSAFE_PATH)
    idle_bytes, newest = idle
    try:
        is_dir = ctx.fs.lstat(entry).is_dir
    except OSError:
        return keep(LiveRetentionKeepReason.UNSAFE_PATH)
    result.candidates.append(
        LiveRetentionCandidate(
            rule_kind=rule_kind,
            path=entry,
            root=root,
            is_dir=is_dir,
            target_id=label,
            age_hours=round(max(0.0, (ctx.now - newest) / HOUR), 1),
            reason=reason,
            bytes_measure=_measure_entry(entry, approx_bytes=idle_bytes, measure_bytes=ctx.measure_bytes, sizer=ctx.sizer),
        )
    )
    return True


JOB_CACHE_EPHEMERAL_CONTAINERS: tuple[str, ...] = ("runs", "outputs")
JOB_CACHE_EPHEMERAL_PREFIXES: tuple[str, ...] = ("sim-mutant-",)


def _scan_job_cache_root(
    root: Path,
    *,
    idle_hours: float,
    target: Path | None,
    proc: ProcessPort,
    ctx: _ScanContext,
) -> None:
    """Scan idle job cache slugs (`<root>/<slug>`) and leaked ephemeral subdirs inside active slugs:
    `<slug>/runs/*`, `<slug>/outputs/*`, `<slug>/sim-mutant-*`, and `<slug>/cache/sim-mutant-*`."""
    fs, result = ctx.fs, ctx.result
    if fs.is_symlink(root) or not fs.is_dir(root) or fs.resolve(root) != root:
        return
    idle_hours = age_cutoff("job_cache_idle_hours", idle_hours, floor=1)
    cutoff = ctx.now - idle_hours * HOUR
    reason = f"job cache idle longer than {idle_hours:g}h and not in use"
    rule = LiveRetentionRuleKind.IDLE_JOB_CACHE
    root_busy = proc.busy_entry_names(root)

    for slug in _child_dirs(root, target, fs, result):
        if (target is None or target == slug) and _consider_idle_entry(
            rule, slug, root=root, label=slug.name, busy=root_busy, cutoff=cutoff, reason=reason, ctx=ctx
        ):
            continue
        if target == slug:
            continue

        for container_name in JOB_CACHE_EPHEMERAL_CONTAINERS:
            container = slug / container_name
            if target is not None and not target.is_relative_to(container):
                continue
            if fs.is_symlink(container) or not fs.is_dir(container):
                continue
            children = _child_dirs(container, target, fs, result)
            if not children:
                continue
            container_busy = proc.busy_entry_names(container)
            for child in children:
                label = (
                    f"{slug.name}/{child.name}" if container_name == "runs" else f"{slug.name}/{container_name}/{child.name}"
                )
                _consider_idle_entry(
                    rule, child, root=root, label=label, busy=container_busy, cutoff=cutoff, reason=reason, ctx=ctx
                )

        for parent, rel_prefix in ((slug, slug.name), (slug / "cache", f"{slug.name}/cache")):
            if target is not None and target.parent != parent:
                continue
            if parent != slug and (fs.is_symlink(parent) or not fs.is_dir(parent)):
                continue
            leaked = [
                child
                for child in _child_dirs(parent, target, fs, result)
                if child.name.startswith(JOB_CACHE_EPHEMERAL_PREFIXES)
            ]
            if not leaked:
                continue
            parent_busy = proc.busy_entry_names(parent)
            for child in leaked:
                _consider_idle_entry(
                    rule,
                    child,
                    root=root,
                    label=f"{rel_prefix}/{child.name}",
                    busy=parent_busy,
                    cutoff=cutoff,
                    reason=reason,
                    ctx=ctx,
                )


def has_rebuild_marker(entry: Path, markers: tuple[str, ...], fs: FilesystemPort) -> bool:
    """True when `entry` holds a regular-file marker: a CACHEDIR.TAG with the standard signature, or a pyvenv.cfg."""
    for name in markers:
        marker = entry / name
        try:
            if not fs.lstat(marker).is_reg:
                continue
            if name != CACHEDIR_TAG or fs.read_bytes(marker).startswith(CACHEDIR_TAG_SIGNATURE):
                return True
        except OSError:
            continue
    return False


def scratch_static_keep_reason(
    entry: Path,
    policy: ScratchRootPolicy,
    *,
    owned_roots: tuple[Path, ...],
    session_roots: tuple[Path, ...],
    fs: FilesystemPort,
) -> LiveRetentionKeepReason | None:
    """Keep reason that needs no activity check, in priority order; None means check use and age next."""
    try:
        st = fs.lstat(entry)
    except OSError:
        return LiveRetentionKeepReason.UNSAFE_PATH
    if st.is_symlink or not (st.is_dir or st.is_reg):
        return LiveRetentionKeepReason.UNSAFE_PATH
    if entry.name.startswith("."):
        return LiveRetentionKeepReason.HIDDEN_NAME
    if any(fnmatch.fnmatchcase(entry.name, pattern) for pattern in policy.keep):
        return LiveRetentionKeepReason.KEEP_LIST
    if any(s == entry or s.is_relative_to(entry) or entry.is_relative_to(s) for s in session_roots):
        return LiveRetentionKeepReason.AGENT_SESSIONS
    if any(owned == entry or owned.is_relative_to(entry) for owned in owned_roots):
        return LiveRetentionKeepReason.OWNED_BY_OTHER_RULE
    if policy.markers and not (st.is_dir and has_rebuild_marker(entry, policy.markers, fs)):
        return LiveRetentionKeepReason.NO_REBUILD_MARKER
    return None


def _scan_scratch_root(
    policy: ScratchRootPolicy,
    *,
    owned_roots: tuple[Path, ...],
    session_roots: tuple[Path, ...],
    target: Path | None,
    proc: ProcessPort,
    ctx: _ScanContext,
) -> None:
    """Record one outcome for every direct child of a scratch root: a candidate once its whole subtree is idle
    past `policy.days`, or a kept item with the first reason that applies."""
    fs, result, root = ctx.fs, ctx.result, policy.path
    if fs.is_symlink(root) or not fs.is_dir(root) or fs.resolve(root) != root:
        return
    days = age_cutoff("scratch_roots.days", policy.days, floor=7)
    rule = LiveRetentionRuleKind.IDLE_CACHE_SCRATCH
    try:
        children = sorted(fs.iterdir(root), key=lambda p: p.name)
    except OSError as exc:
        result.errors.append(f"{root}: {exc}")
        return
    busy = proc.busy_entry_names(root)
    for entry in children:
        if target is not None and target != entry:
            continue
        static = scratch_static_keep_reason(entry, policy, owned_roots=owned_roots, session_roots=session_roots, fs=fs)
        if static is not None:
            result.kept.append(KeptLiveRetentionItem(rule, entry, static, entry.name))
            continue
        _consider_idle_entry(
            rule,
            entry,
            root=root,
            label=entry.name,
            busy=busy,
            cutoff=ctx.now - days * DAY,
            reason=f"scratch entry unchanged for {days:g}d and not in use",
            ctx=ctx,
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
    ctx = _ScanContext(guard=guard, fs=fs, sizer=sizer, now=now, mounts=mounts, measure_bytes=measure_bytes, result=result)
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
                    _scan_job_cache_root(cache_root, idle_hours=policy.job_cache_idle_hours, target=target, proc=proc, ctx=ctx)
            case LiveRetentionRuleKind.IDLE_CACHE_SCRATCH:
                for scratch in policy.scratch_roots:
                    if target is not None and not target.is_relative_to(scratch.path):
                        continue
                    _scan_scratch_root(
                        scratch,
                        owned_roots=tuple(r for r in policy.allowed_roots() if r != scratch.path),
                        session_roots=policy.agent_session_roots,
                        target=target,
                        proc=proc,
                        ctx=ctx,
                    )
            case _ as unreachable:
                assert_never(unreachable)

    return result


def child_states(parent: Path, scan: LiveRetentionScan) -> dict[Path, tuple[ChildState, str]]:
    """Map each direct child of `parent` that a rule decided on to (state, reason); absent children have no rule."""
    states: dict[Path, tuple[ChildState, str]] = {}
    for cand in scan.candidates:
        if cand.path.parent == parent:
            states[cand.path] = (ChildState.REMOVE, f"{cand.reason} (idle {cand.age_hours / 24:.1f}d)")
    for kept in scan.kept:
        if kept.path.parent == parent:
            states[kept.path] = (ChildState.KEEP, kept.reason.value)
    return states
