"""Pure stale temp-entry classification, tmpfs pressure relief, inner-container pruning, and summary formatting."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypedDict

from ..ports.protocols import ClockPort, FilesystemPort, ProcessPort
from .config import TmpPressurePolicy, age_cutoff
from .types import (
    ActionOutcome,
    FileStat,
    FilesystemUsage,
    TmpKeepReason,
    TmpPressureDriver,
    TmpPressureLevel,
    TmpPressureSnapshot,
)

PROTECTED_NAMES: tuple[str, ...] = (
    ".X11-unix",
    ".ICE-unix",
    ".XIM-unix",
    ".font-unix",
    ".Test-unix",
    ".X*-lock",
    "systemd-private-*",
    "ssh-*",
    "tmux-*",
)

_DOT_TMP_RANDOM = re.compile(r"^\.tmp[A-Za-z0-9_]{5,}$")
_TMP_DOT_RANDOM = re.compile(r"^tmp\.[A-Za-z0-9_]{5,}$")
_TMP_RANDOM = re.compile(r"^tmp[A-Za-z0-9_]{6,}$")
_HEX_HASH = re.compile(r"^[0-9a-fA-F]{16,}$")
_RANDOM_SUFFIX = re.compile(r"(?<=[-_.])(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{6,}$")

_TOCTOU_REFRESH_OPS = 256
_TOCTOU_REFRESH_SECONDS = 0.5


def protected_patterns(uid: int, extra_patterns: tuple[str, ...] = ()) -> tuple[str, ...]:
    defaults = (*PROTECTED_NAMES, f"claude-{uid}", f"codex-daemon-{uid}")
    if not extra_patterns:
        return defaults
    return (*defaults, *extra_patterns)


def is_protected(name: str, uid: int, extra_patterns: tuple[str, ...] = ()) -> bool:
    return any(fnmatch.fnmatchcase(name, pat) for pat in protected_patterns(uid, extra_patterns))


def top_entry_name(path: str, root: str) -> str | None:
    prefix = root.rstrip("/") + "/"
    if not path.startswith(prefix):
        return None
    rest = path[len(prefix) :]
    name = rest.split("/", 1)[0]
    return name or None


def _with_children(prefix: str, children: tuple[str, ...]) -> str:
    if children:
        return prefix + " {" + ",".join(children[:4]) + ("" if len(children) <= 4 else ",...") + "}"
    return prefix


def name_pattern(name: str, children: tuple[str, ...] = ()) -> str:
    """Group key for summary output: random parts become '*', digit runs become 'N'."""
    if _DOT_TMP_RANDOM.match(name):
        return _with_children(".tmp*", children)
    if _TMP_DOT_RANDOM.match(name):
        return _with_children("tmp.*", children)
    if _TMP_RANDOM.match(name):
        return _with_children("tmp*", children)
    if _HEX_HASH.match(name):
        return "*"
    pat = _RANDOM_SUFFIX.sub("*", name)
    return re.sub(r"\d+", "N", pat)


def classify_pressure(usage: FilesystemUsage | None, policy: TmpPressurePolicy) -> TmpPressureSnapshot:
    """Classify filesystem byte and inode utilization into an explicit pressure level and driver."""
    if usage is None or (usage.total_bytes <= 0 and usage.total_inodes <= 0):
        return TmpPressureSnapshot(
            level=TmpPressureLevel.UNKNOWN,
            driver=TmpPressureDriver.NONE,
            fstype=usage.fstype if usage is not None else "",
            total_bytes=usage.total_bytes if usage is not None else 0,
            avail_bytes=usage.avail_bytes if usage is not None else 0,
            bytes_used_pct=0.0,
            total_inodes=usage.total_inodes if usage is not None else 0,
            avail_inodes=usage.avail_inodes if usage is not None else 0,
            inodes_used_pct=0.0,
        )
    b_pct = usage.bytes_used_pct
    i_pct = usage.inodes_used_pct
    if b_pct >= policy.critical_pct or i_pct >= policy.critical_pct:
        level = TmpPressureLevel.CRITICAL
        threshold = policy.critical_pct
    elif b_pct >= policy.warn_pct or i_pct >= policy.warn_pct:
        level = TmpPressureLevel.ELEVATED
        threshold = policy.warn_pct
    else:
        level = TmpPressureLevel.NORMAL
        threshold = policy.warn_pct

    if level is TmpPressureLevel.NORMAL:
        driver = TmpPressureDriver.NONE
    else:
        b_hot = b_pct >= threshold
        i_hot = i_pct >= threshold
        if b_hot and i_hot:
            driver = TmpPressureDriver.BOTH
        elif i_hot:
            driver = TmpPressureDriver.INODES
        else:
            driver = TmpPressureDriver.BYTES

    return TmpPressureSnapshot(
        level=level,
        driver=driver,
        fstype=usage.fstype,
        total_bytes=usage.total_bytes,
        avail_bytes=usage.avail_bytes,
        bytes_used_pct=b_pct,
        total_inodes=usage.total_inodes,
        avail_inodes=usage.avail_inodes,
        inodes_used_pct=i_pct,
    )


def _project_usage(usage: FilesystemUsage | None, freed_bytes: int, freed_inodes: int) -> FilesystemUsage | None:
    if usage is None:
        return None
    avail_bytes = min(usage.total_bytes, usage.avail_bytes + max(0, freed_bytes))
    avail_inodes = min(usage.total_inodes, usage.avail_inodes + max(0, freed_inodes))
    return FilesystemUsage(
        total_bytes=usage.total_bytes,
        avail_bytes=avail_bytes,
        total_inodes=usage.total_inodes,
        avail_inodes=avail_inodes,
        fstype=usage.fstype,
    )


def _pressure_target_met(usage: FilesystemUsage | None, policy: TmpPressurePolicy) -> bool:
    if usage is None or (usage.total_bytes <= 0 and usage.total_inodes <= 0):
        return True
    return usage.bytes_used_pct < policy.target_pct and usage.inodes_used_pct < policy.target_pct


def _effective_age_hours(age_hours: float, level: TmpPressureLevel, policy: TmpPressurePolicy | None) -> float:
    if policy is None:
        return age_hours
    if level is TmpPressureLevel.CRITICAL:
        return min(age_hours, policy.critical_age_hours)
    if level is TmpPressureLevel.ELEVATED:
        return min(age_hours, policy.elevated_age_hours)
    return age_hours


@dataclass(frozen=True)
class TmpEntry:
    name: str
    path: Path
    pattern: str
    age_hours: float
    bytes: int
    action: ActionOutcome
    reason: str
    keep_reason: TmpKeepReason | None = None
    inodes: int = 1

    def __post_init__(self) -> None:
        if self.action is ActionOutcome.KEPT and self.keep_reason is None:
            raise ValueError("KEPT TmpEntry requires an explicit keep_reason")
        if self.action is not ActionOutcome.KEPT and self.keep_reason is not None:
            raise ValueError(f"{self.action.value} TmpEntry must not carry keep_reason")


class TmpGroup(TypedDict):
    """Removed tmp entries that share one pattern."""

    pattern: str
    count: int
    inodes: int
    bytes: int
    min_age_hours: float
    max_age_hours: float


@dataclass
class TmpSweepResult:
    root: Path
    age_hours: float
    dry_run: bool
    entries: list[TmpEntry] = field(default_factory=list)
    effective_age_hours: float | None = None
    pressure_before: TmpPressureSnapshot | None = None
    pressure_after: TmpPressureSnapshot | None = None

    def __post_init__(self) -> None:
        if self.effective_age_hours is None:
            self.effective_age_hours = self.age_hours

    @property
    def removed(self) -> list[TmpEntry]:
        return [e for e in self.entries if e.action in (ActionOutcome.DELETED, ActionOutcome.WOULD_DELETE)]

    @property
    def inodes_removed(self) -> int:
        return sum(e.inodes for e in self.removed)

    @property
    def errors(self) -> list[TmpEntry]:
        return [e for e in self.entries if e.action is ActionOutcome.ERROR]

    def kept_by_reason(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for entry in self.entries:
            if entry.action is ActionOutcome.KEPT and entry.keep_reason is not None:
                key = entry.keep_reason.value
                out[key] = out.get(key, 0) + 1
        return dict(sorted(out.items()))

    def groups(self) -> list[TmpGroup]:
        agg: dict[str, dict[str, float]] = {}
        for entry in self.removed:
            group = agg.setdefault(
                entry.pattern,
                {"count": 0, "inodes": 0, "bytes": 0, "min_age": entry.age_hours, "max_age": entry.age_hours},
            )
            group["count"] += 1
            group["inodes"] += entry.inodes
            group["bytes"] += entry.bytes
            group["min_age"] = min(group["min_age"], entry.age_hours)
            group["max_age"] = max(group["max_age"], entry.age_hours)
        rows: list[TmpGroup] = [
            {
                "pattern": pat,
                "count": int(group["count"]),
                "inodes": int(group["inodes"]),
                "bytes": int(group["bytes"]),
                "min_age_hours": round(group["min_age"], 1),
                "max_age_hours": round(group["max_age"], 1),
            }
            for pat, group in agg.items()
        ]
        inode_first = self.pressure_before is not None and self.pressure_before.driver is TmpPressureDriver.INODES
        if inode_first:
            rows.sort(key=lambda row: (row["inodes"], row["bytes"], row["count"]), reverse=True)
        else:
            rows.sort(key=lambda row: (row["bytes"], row["inodes"], row["count"]), reverse=True)
        return rows

    def to_dict(self) -> dict[str, object]:
        return {
            "root": str(self.root),
            "age_hours": self.age_hours,
            "effective_age_hours": self.effective_age_hours,
            "dry_run": self.dry_run,
            "removed": len(self.removed),
            "inodes": self.inodes_removed,
            "bytes": sum(e.bytes for e in self.removed),
            "pressure_before": self.pressure_before.to_dict() if self.pressure_before is not None else None,
            "pressure_after": self.pressure_after.to_dict() if self.pressure_after is not None else None,
            "kept": self.kept_by_reason(),
            "errors": [f"{e.path}: {e.reason}" for e in self.errors],
            "groups": self.groups(),
        }


def inspect_tree(
    path: Path,
    root_dev: int,
    st: FileStat,
    fs: FilesystemPort,
) -> tuple[int, int, float, TmpKeepReason | None, str | None]:
    """Return (allocated_bytes, inode_count, newest_mtime, keep_reason, detail) without following symlinks."""
    total = st.blocks * 512
    inodes = 1
    newest = st.mtime
    if not st.is_dir:
        return total, inodes, newest, None, None
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            children = fs.scandir_entries(current)
        except OSError as exc:
            return total, inodes, newest, TmpKeepReason.UNREADABLE, f"unreadable: {exc.strerror}"
        for child_path, cst in children:
            if cst.dev != root_dev:
                return total, inodes, newest, TmpKeepReason.CROSSES_FILESYSTEM, TmpKeepReason.CROSSES_FILESYSTEM.value
            total += cst.blocks * 512
            inodes += 1
            newest = max(newest, cst.mtime)
            if cst.is_dir:
                stack.append(child_path)
    return total, inodes, newest, None, None


def _first_children(path: Path, st: FileStat, fs: FilesystemPort) -> tuple[str, ...]:
    if not st.is_dir:
        return ()
    try:
        return tuple(sorted(p.name for p in fs.iterdir(path)))
    except OSError:
        return ()


def _mount_names_under(root: Path, mounts: tuple[Path, ...]) -> set[str]:
    root_prefix = str(root).rstrip("/") + "/"
    return {n for n in (top_entry_name(str(m), str(root)) for m in mounts if str(m).startswith(root_prefix)) if n}


@dataclass(frozen=True)
class _SweepCandidate:
    name: str
    container: Path
    child_name: str
    path: Path
    st: FileStat
    pattern: str
    age_hours: float
    age_seconds: float
    bytes: int
    inodes: int


@dataclass
class _ToctouCache:
    proc: ProcessPort
    clock: ClockPort
    mounts_override: tuple[Path, ...] | None
    busy_override: frozenset[str] | None
    canonical_root: Path
    mounts: tuple[Path, ...] | None = None
    busy_by_container: dict[Path, frozenset[str]] = field(default_factory=dict)
    last_refresh_mono: float = 0.0
    ops_since_refresh: int = 0

    def ensure_fresh(self, container: Path) -> tuple[frozenset[str], tuple[Path, ...]]:
        now_mono = self.clock.monotonic()
        stale_window = (
            self.mounts is None
            or self.ops_since_refresh >= _TOCTOU_REFRESH_OPS
            or (now_mono - self.last_refresh_mono) >= _TOCTOU_REFRESH_SECONDS
        )
        if stale_window:
            self.mounts = self.proc.mounts() if self.mounts_override is None else self.mounts_override
            self.busy_by_container.clear()
            self.last_refresh_mono = now_mono
            self.ops_since_refresh = 0
        if container not in self.busy_by_container:
            if self.busy_override is not None and container == self.canonical_root:
                self.busy_by_container[container] = self.busy_override
            else:
                self.busy_by_container[container] = self.proc.busy_entry_names(container)
        self.ops_since_refresh += 1
        assert self.mounts is not None
        return self.busy_by_container[container], self.mounts


def _resolve_inner_containers(
    canonical_root: Path,
    top_path: Path,
    inner_prune_globs: tuple[str, ...],
    *,
    owner_uid: int,
    root_dev: int,
    mounts: tuple[Path, ...],
    fs: FilesystemPort,
) -> list[tuple[Path, str]]:
    """Expand relative inner-prune globs under a single top-level directory without crossing symlinks or mounts."""
    top_name = top_path.name
    matched: list[tuple[Path, str]] = []
    seen: set[Path] = set()
    for raw_glob in inner_prune_globs:
        parts = [p for p in raw_glob.strip("/").split("/") if p]
        if not parts or not fnmatch.fnmatchcase(top_name, parts[0]):
            continue
        frontier: list[tuple[Path, str]] = [(top_path, top_name)]
        for seg in parts[1:]:
            next_frontier: list[tuple[Path, str]] = []
            for cur_dir, cur_rel in frontier:
                mount_names = _mount_names_under(cur_dir, mounts)
                try:
                    entries = sorted(fs.iterdir(cur_dir), key=lambda p: p.name)
                except OSError:
                    continue
                for child in entries:
                    if not fnmatch.fnmatchcase(child.name, seg):
                        continue
                    if child.name in mount_names:
                        continue
                    try:
                        cst = fs.lstat(child)
                    except OSError:
                        continue
                    if cst.is_symlink or not cst.is_dir or cst.uid != owner_uid or cst.dev != root_dev:
                        continue
                    next_frontier.append((child, f"{cur_rel}/{child.name}"))
            frontier = next_frontier
        for target_dir, rel_dir in frontier:
            if target_dir not in seen and target_dir != canonical_root:
                seen.add(target_dir)
                matched.append((target_dir, rel_dir))
    return matched


def _matches_any_inner_prefix(name: str, inner_prune_globs: tuple[str, ...]) -> bool:
    for raw_glob in inner_prune_globs:
        first = raw_glob.strip("/").split("/", 1)[0]
        if first and fnmatch.fnmatchcase(name, first):
            return True
    return False


def _pressure_sort_key(
    cand: _SweepCandidate,
    driver: TmpPressureDriver,
    usage: FilesystemUsage | None,
) -> tuple[float, float, float]:
    if driver is TmpPressureDriver.INODES:
        return (float(cand.inodes), float(cand.bytes), cand.age_hours)
    if driver is TmpPressureDriver.BOTH and usage is not None:
        b_share = cand.bytes / max(1, usage.total_bytes)
        i_share = cand.inodes / max(1, usage.total_inodes)
        return (b_share + i_share, float(cand.inodes), cand.age_hours)
    return (float(cand.bytes), float(cand.inodes), cand.age_hours)


def sweep_tmp_entries(
    root: Path,
    *,
    fs: FilesystemPort,
    proc: ProcessPort,
    clock: ClockPort,
    age_hours: float = 24.0,
    dry_run: bool = True,
    uid: int | None = None,
    extra_protected_names: tuple[str, ...] = (),
    inner_prune_globs: tuple[str, ...] = (),
    pressure_policy: TmpPressurePolicy | None = None,
    usage_override: FilesystemUsage | None = None,
    mounts_override: tuple[Path, ...] | None = None,
    busy_override: frozenset[str] | None = None,
) -> TmpSweepResult:
    """Scan root and remove (or preview) stale entries owned by uid, with optional tmpfs pressure relief."""
    age_hours = age_cutoff("age_hours", age_hours)
    owner_uid = fs.current_uid() if uid is None else uid
    now = clock.now()
    canonical_root = fs.realpath(root)

    policy_for_snapshot = pressure_policy or TmpPressurePolicy()
    usage_before = usage_override if usage_override is not None else fs.fs_usage(canonical_root)
    pressure_before = classify_pressure(usage_before, policy_for_snapshot) if usage_before is not None else None
    initial_effective_age = (
        _effective_age_hours(age_hours, pressure_before.level, pressure_policy) if pressure_before is not None else age_hours
    )

    result = TmpSweepResult(
        root=canonical_root,
        age_hours=age_hours,
        effective_age_hours=initial_effective_age,
        dry_run=dry_run,
        pressure_before=pressure_before,
        pressure_after=pressure_before,
    )
    try:
        root_dev = fs.stat(canonical_root).dev
        children = sorted(fs.iterdir(canonical_root), key=lambda p: p.name)
    except OSError as exc:
        result.entries.append(
            TmpEntry("", canonical_root, "", 0.0, 0, ActionOutcome.ERROR, f"cannot read root: {exc.strerror}", inodes=0)
        )
        return result

    mounts = proc.mounts() if mounts_override is None else mounts_override
    mount_names = _mount_names_under(canonical_root, mounts)
    busy = proc.busy_entry_names(canonical_root) if busy_override is None else busy_override
    baseline_cutoff = age_hours * 3600.0
    min_cutoff = initial_effective_age * 3600.0

    baseline_candidates: list[_SweepCandidate] = []
    pressure_candidates: list[_SweepCandidate] = []
    inner_scan_tops: list[Path] = []

    def append_kept(
        entry_name: str,
        entry_path: Path,
        pattern: str,
        keep_reason: TmpKeepReason,
        age: float = 0.0,
        detail: str | None = None,
        size: int = 0,
        inodes: int = 1,
    ) -> None:
        result.entries.append(
            TmpEntry(
                entry_name,
                entry_path,
                pattern,
                age,
                size,
                ActionOutcome.KEPT,
                detail or keep_reason.value,
                keep_reason,
                inodes=inodes,
            )
        )

    # --- Phase 1: Scan top-level entries ---
    for path in children:
        name = path.name
        pat = name_pattern(name)
        try:
            st = fs.lstat(path)
        except OSError:
            continue
        if st.uid != owner_uid:
            append_kept(name, path, pat, TmpKeepReason.OTHER_OWNER)
            continue
        if is_protected(name, owner_uid, extra_protected_names):
            append_kept(name, path, pat, TmpKeepReason.PROTECTED_NAME)
            continue
        if name in mount_names or st.dev != root_dev:
            append_kept(name, path, pat, TmpKeepReason.MOUNT_POINT)
            continue
        if st.is_socket:
            append_kept(name, path, pat, TmpKeepReason.SOCKET)
            continue

        matches_inner = st.is_dir and not st.is_symlink and _matches_any_inner_prefix(name, inner_prune_globs)

        if name in busy:
            append_kept(name, path, pat, TmpKeepReason.IN_USE)
            if matches_inner:
                inner_scan_tops.append(path)
            continue
        if now - st.mtime < min_cutoff:
            append_kept(name, path, pat, TmpKeepReason.RECENT, max(0.0, (now - st.mtime) / 3600.0))
            if matches_inner:
                inner_scan_tops.append(path)
            continue

        size, inodes, newest, problem_kind, problem_detail = inspect_tree(path, root_dev, st, fs)
        age_s = max(0.0, now - newest)
        age = age_s / 3600.0
        if problem_kind is not None:
            append_kept(name, path, pat, problem_kind, age, detail=problem_detail, size=size, inodes=inodes)
            continue
        if age_s < min_cutoff:
            append_kept(name, path, pat, TmpKeepReason.RECENT, age, size=size, inodes=inodes)
            if matches_inner:
                inner_scan_tops.append(path)
            continue

        entry_pattern = name_pattern(name, _first_children(path, st, fs))
        cand = _SweepCandidate(
            name=name,
            container=canonical_root,
            child_name=name,
            path=path,
            st=st,
            pattern=entry_pattern,
            age_hours=age,
            age_seconds=age_s,
            bytes=size,
            inodes=inodes,
        )
        if age_s >= baseline_cutoff:
            baseline_candidates.append(cand)
        elif matches_inner:
            append_kept(name, path, pat, TmpKeepReason.RECENT, age, size=size, inodes=inodes)
            inner_scan_tops.append(path)
        else:
            pressure_candidates.append(cand)

    # --- Phase 1b: Scan stale children inside allowlisted shared scratch containers ---
    for top_path in inner_scan_tops:
        containers = _resolve_inner_containers(
            canonical_root,
            top_path,
            inner_prune_globs,
            owner_uid=owner_uid,
            root_dev=root_dev,
            mounts=mounts,
            fs=fs,
        )
        for container_path, rel_container in containers:
            inner_mounts = _mount_names_under(container_path, mounts)
            inner_busy = proc.busy_entry_names(container_path)
            try:
                inner_children = sorted(fs.iterdir(container_path), key=lambda p: p.name)
            except OSError:
                continue
            container_pat = "/".join(name_pattern(seg) for seg in rel_container.split("/"))
            for child_path in inner_children:
                child_name = child_path.name
                rel_name = f"{rel_container}/{child_name}"
                child_pat = f"{container_pat}/{name_pattern(child_name)}"
                try:
                    cst = fs.lstat(child_path)
                except OSError:
                    continue
                if cst.uid != owner_uid:
                    append_kept(rel_name, child_path, child_pat, TmpKeepReason.OTHER_OWNER)
                    continue
                if child_name in inner_mounts or cst.dev != root_dev:
                    append_kept(rel_name, child_path, child_pat, TmpKeepReason.MOUNT_POINT)
                    continue
                if cst.is_socket:
                    append_kept(rel_name, child_path, child_pat, TmpKeepReason.SOCKET)
                    continue
                if child_name in inner_busy:
                    append_kept(rel_name, child_path, child_pat, TmpKeepReason.IN_USE)
                    continue
                if now - cst.mtime < min_cutoff:
                    append_kept(rel_name, child_path, child_pat, TmpKeepReason.RECENT, max(0.0, (now - cst.mtime) / 3600.0))
                    continue

                size, inodes, newest, problem_kind, problem_detail = inspect_tree(child_path, root_dev, cst, fs)
                age_s = max(0.0, now - newest)
                age = age_s / 3600.0
                if problem_kind is not None:
                    append_kept(
                        rel_name, child_path, child_pat, problem_kind, age, detail=problem_detail, size=size, inodes=inodes
                    )
                    continue
                if age_s < min_cutoff:
                    append_kept(rel_name, child_path, child_pat, TmpKeepReason.RECENT, age, size=size, inodes=inodes)
                    continue

                cand = _SweepCandidate(
                    name=rel_name,
                    container=container_path,
                    child_name=child_name,
                    path=child_path,
                    st=cst,
                    pattern=child_pat,
                    age_hours=age,
                    age_seconds=age_s,
                    bytes=size,
                    inodes=inodes,
                )
                if age_s >= baseline_cutoff:
                    baseline_candidates.append(cand)
                else:
                    pressure_candidates.append(cand)

    toctou = _ToctouCache(
        proc=proc,
        clock=clock,
        mounts_override=mounts_override,
        busy_override=busy_override,
        canonical_root=canonical_root,
    )
    projected_freed_bytes = 0
    projected_freed_inodes = 0

    def execute_candidate(cand: _SweepCandidate, *, active_cutoff: float, reason: str) -> bool:
        nonlocal projected_freed_bytes, projected_freed_inodes
        if dry_run:
            result.entries.append(
                TmpEntry(
                    cand.name,
                    cand.path,
                    cand.pattern,
                    cand.age_hours,
                    cand.bytes,
                    ActionOutcome.WOULD_DELETE,
                    reason,
                    inodes=cand.inodes,
                )
            )
            projected_freed_bytes += cand.bytes
            projected_freed_inodes += cand.inodes
            return True

        # Live TOCTOU recheck: verify active processes, mounts, identity, ownership, and mtime right before delete.
        live_busy, live_mounts = toctou.ensure_fresh(cand.container)
        if cand.child_name in live_busy:
            append_kept(
                cand.name, cand.path, cand.pattern, TmpKeepReason.IN_USE, cand.age_hours, size=cand.bytes, inodes=cand.inodes
            )
            return False
        if cand.child_name in _mount_names_under(cand.container, live_mounts):
            append_kept(
                cand.name,
                cand.path,
                cand.pattern,
                TmpKeepReason.MOUNT_POINT,
                cand.age_hours,
                size=cand.bytes,
                inodes=cand.inodes,
            )
            return False
        try:
            live_st = fs.lstat(cand.path)
        except OSError:
            return False
        if (
            live_st.uid != owner_uid
            or live_st.dev != root_dev
            or live_st.ino != cand.st.ino
            or live_st.mode != cand.st.mode
            or clock.now() - live_st.mtime < active_cutoff
        ):
            append_kept(
                cand.name,
                cand.path,
                cand.pattern,
                TmpKeepReason.CHANGED_DURING_SWEEP,
                cand.age_hours,
                size=cand.bytes,
                inodes=cand.inodes,
            )
            return False
        try:
            if live_st.is_dir:
                fs.rmtree(cand.path, allow_readonly_retry=True)
            else:
                fs.unlink(cand.path)
            result.entries.append(
                TmpEntry(
                    cand.name,
                    cand.path,
                    cand.pattern,
                    cand.age_hours,
                    cand.bytes,
                    ActionOutcome.DELETED,
                    reason,
                    inodes=cand.inodes,
                )
            )
            projected_freed_bytes += cand.bytes
            projected_freed_inodes += cand.inodes
            return True
        except FileNotFoundError:
            return False
        except OSError as exc:
            result.entries.append(
                TmpEntry(cand.name, cand.path, cand.pattern, cand.age_hours, 0, ActionOutcome.ERROR, str(exc), inodes=0)
            )
            return False

    # --- Phase 2: Execute baseline stale candidates (>= age_hours) ---
    for cand in baseline_candidates:
        execute_candidate(cand, active_cutoff=baseline_cutoff, reason="stale")

    def current_usage() -> FilesystemUsage | None:
        if dry_run or usage_override is not None:
            return _project_usage(usage_before, projected_freed_bytes, projected_freed_inodes)
        return fs.fs_usage(canonical_root)

    # --- Phase 3: Pressure-triggered relief for [effective_age_hours, age_hours) ---
    if pressure_policy is not None and pressure_candidates:
        usage_now = current_usage()
        pressure_now = classify_pressure(usage_now, pressure_policy) if usage_now is not None else None
        if usage_now is None or _pressure_target_met(usage_now, pressure_policy):
            result.effective_age_hours = age_hours
            for cand in pressure_candidates:
                append_kept(
                    cand.name,
                    cand.path,
                    cand.pattern,
                    TmpKeepReason.PRESSURE_TARGET_MET,
                    cand.age_hours,
                    size=cand.bytes,
                    inodes=cand.inodes,
                )
        else:
            # Re-evaluate tier after baseline cleanup: e.g. CRITICAL -> ELEVATED tightens only to elevated_age_hours.
            active_level = pressure_now.level if pressure_now is not None else TmpPressureLevel.NORMAL
            if active_level is TmpPressureLevel.NORMAL:
                active_level = TmpPressureLevel.ELEVATED
            active_age_hours = _effective_age_hours(age_hours, active_level, pressure_policy)
            result.effective_age_hours = active_age_hours
            active_driver = (
                pressure_now.driver
                if pressure_now is not None and pressure_now.driver is not TmpPressureDriver.NONE
                else (pressure_before.driver if pressure_before is not None else TmpPressureDriver.BYTES)
            )
            elevated_cutoff = min(age_hours, pressure_policy.elevated_age_hours) * 3600.0
            ordered = sorted(
                pressure_candidates,
                key=lambda c: (
                    1 if c.age_seconds >= elevated_cutoff else 0,
                    *_pressure_sort_key(c, active_driver, usage_now),
                ),
                reverse=True,
            )
            for cand in ordered:
                usage_now = current_usage()
                if _pressure_target_met(usage_now, pressure_policy):
                    append_kept(
                        cand.name,
                        cand.path,
                        cand.pattern,
                        TmpKeepReason.PRESSURE_TARGET_MET,
                        cand.age_hours,
                        size=cand.bytes,
                        inodes=cand.inodes,
                    )
                    continue
                live_snap = classify_pressure(usage_now, pressure_policy)
                step_level = (
                    TmpPressureLevel.CRITICAL if live_snap.level is TmpPressureLevel.CRITICAL else TmpPressureLevel.ELEVATED
                )
                step_age_hours = _effective_age_hours(age_hours, step_level, pressure_policy)
                step_cutoff = step_age_hours * 3600.0
                if cand.age_seconds < step_cutoff:
                    append_kept(
                        cand.name,
                        cand.path,
                        cand.pattern,
                        TmpKeepReason.RECENT,
                        cand.age_hours,
                        size=cand.bytes,
                        inodes=cand.inodes,
                    )
                    continue
                step_driver = live_snap.driver if live_snap.driver is not TmpPressureDriver.NONE else active_driver
                execute_candidate(
                    cand,
                    active_cutoff=step_cutoff,
                    reason=f"pressure:{step_level.value}/{step_driver.value}",
                )

    usage_after = current_usage()
    result.pressure_after = classify_pressure(usage_after, policy_for_snapshot) if usage_after is not None else None
    return result


def _fmt_age(hours: float) -> str:
    return f"{hours:.0f}h" if hours < 48 else f"{hours / 24:.0f}d"


def format_summary(result: TmpSweepResult, *, limit: int = 30) -> list[str]:
    verb = "would remove" if result.dry_run else "removed"
    total = sum(e.bytes for e in result.removed)
    total_inodes = result.inodes_removed
    kept = ", ".join(f"{k}={v}" for k, v in result.kept_by_reason().items()) or "none"
    pressure_note = ""
    if result.pressure_before is not None:
        pb = result.pressure_before
        pa = result.pressure_after or pb
        fs_label = pb.fstype or "fs"
        pressure_note = (
            f" [{fs_label} {pb.level.value}: bytes {pb.bytes_used_pct:.1f}%->{pa.bytes_used_pct:.1f}%, "
            f"inodes {pb.inodes_used_pct:.1f}%->{pa.inodes_used_pct:.1f}%]"
        )
    eff_age = result.effective_age_hours if result.effective_age_hours is not None else result.age_hours
    age_note = (
        f"age >= {result.age_hours:g}h"
        if eff_age == result.age_hours
        else f"age >= {result.age_hours:g}h (pressure >= {eff_age:g}h)"
    )
    lines = [
        (
            f"TMP {result.root} ({age_note}){pressure_note}: {verb} {len(result.removed)} entries, "
            f"{total_inodes} inodes, {total / 1e6:.1f} MB | kept: {kept} | errors={len(result.errors)}"
        )
    ]
    groups = result.groups()
    if groups:
        lines.append(f"  {'count':>6} {'inodes':>8} {'MB':>9}  {'age':>9}  pattern")
        for group in groups[:limit]:
            age = f"{_fmt_age(group['min_age_hours'])}-{_fmt_age(group['max_age_hours'])}"
            lines.append(
                f"  {group['count']:>6} {group['inodes']:>8} {group['bytes'] / 1e6:>9.1f}  {age:>9}  {group['pattern']}"
            )
        if len(groups) > limit:
            rest = groups[limit:]
            lines.append(
                f"  {sum(g['count'] for g in rest):>6} {sum(g['inodes'] for g in rest):>8} "
                f"{sum(g['bytes'] for g in rest) / 1e6:>9.1f}  {'':>9}  ({len(rest)} more patterns)"
            )
    for err in result.errors[:10]:
        lines.append(f"  ERROR {err.path}: {err.reason}")
    return lines
