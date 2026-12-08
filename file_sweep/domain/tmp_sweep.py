"""Pure stale temp-entry classification, leak-pattern grouping, and summary formatting."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..ports.protocols import ClockPort, FilesystemPort, ProcessPort
from .config import age_cutoff
from .types import ActionOutcome, FileStat, TmpKeepReason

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

_TMP_RANDOM = re.compile(r"^tmp[A-Za-z0-9_]{6,}$")
_RANDOM_SUFFIX = re.compile(r"(?<=[-_.])(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{6,}$")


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


def name_pattern(name: str, children: tuple[str, ...] = ()) -> str:
    """Group key for summary output: random parts become '*', digit runs become 'N'."""
    if _TMP_RANDOM.match(name):
        if children:
            return "tmp* {" + ",".join(children[:4]) + ("" if len(children) <= 4 else ",...") + "}"
        return "tmp*"
    pat = _RANDOM_SUFFIX.sub("*", name)
    return re.sub(r"\d+", "N", pat)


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

    def __post_init__(self) -> None:
        if self.action is ActionOutcome.KEPT and self.keep_reason is None:
            raise ValueError("KEPT TmpEntry requires an explicit keep_reason")
        if self.action is not ActionOutcome.KEPT and self.keep_reason is not None:
            raise ValueError(f"{self.action.value} TmpEntry must not carry keep_reason")


@dataclass
class TmpSweepResult:
    root: Path
    age_hours: float
    dry_run: bool
    entries: list[TmpEntry] = field(default_factory=list)

    @property
    def removed(self) -> list[TmpEntry]:
        return [e for e in self.entries if e.action in (ActionOutcome.DELETED, ActionOutcome.WOULD_DELETE)]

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

    def groups(self) -> list[dict[str, object]]:
        agg: dict[str, dict[str, float]] = {}
        for entry in self.removed:
            group = agg.setdefault(
                entry.pattern,
                {"count": 0, "bytes": 0, "min_age": entry.age_hours, "max_age": entry.age_hours},
            )
            group["count"] += 1
            group["bytes"] += entry.bytes
            group["min_age"] = min(group["min_age"], entry.age_hours)
            group["max_age"] = max(group["max_age"], entry.age_hours)
        rows: list[dict[str, object]] = [
            {
                "pattern": pat,
                "count": int(group["count"]),
                "bytes": int(group["bytes"]),
                "min_age_hours": round(group["min_age"], 1),
                "max_age_hours": round(group["max_age"], 1),
            }
            for pat, group in agg.items()
        ]
        rows.sort(key=lambda row: (int(row["bytes"]), int(row["count"])), reverse=True)
        return rows

    def to_dict(self) -> dict[str, object]:
        return {
            "root": str(self.root),
            "age_hours": self.age_hours,
            "dry_run": self.dry_run,
            "removed": len(self.removed),
            "bytes": sum(e.bytes for e in self.removed),
            "kept": self.kept_by_reason(),
            "errors": [f"{e.path}: {e.reason}" for e in self.errors],
            "groups": self.groups(),
        }


def inspect_tree(
    path: Path,
    root_dev: int,
    st: FileStat,
    fs: FilesystemPort,
) -> tuple[int, float, TmpKeepReason | None, str | None]:
    """Return (allocated_bytes, newest_mtime, keep_reason, detail) without following symlinks."""
    total = st.blocks * 512
    newest = st.mtime
    if not st.is_dir:
        return total, newest, None, None
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            children = fs.scandir_entries(current)
        except OSError as exc:
            return total, newest, TmpKeepReason.UNREADABLE, f"unreadable: {exc.strerror}"
        for child_path, cst in children:
            if cst.dev != root_dev:
                return total, newest, TmpKeepReason.CROSSES_FILESYSTEM, TmpKeepReason.CROSSES_FILESYSTEM.value
            total += cst.blocks * 512
            newest = max(newest, cst.mtime)
            if cst.is_dir:
                stack.append(child_path)
    return total, newest, None, None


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
    mounts_override: tuple[Path, ...] | None = None,
    busy_override: frozenset[str] | None = None,
) -> TmpSweepResult:
    """Scan root and remove (or preview) stale top-level entries owned by uid."""
    age_hours = age_cutoff("age_hours", age_hours)
    owner_uid = fs.current_uid() if uid is None else uid
    now = clock.now()
    canonical_root = fs.realpath(root)
    result = TmpSweepResult(root=canonical_root, age_hours=age_hours, dry_run=dry_run)
    try:
        root_dev = fs.stat(canonical_root).dev
        children = sorted(fs.iterdir(canonical_root), key=lambda p: p.name)
    except OSError as exc:
        result.entries.append(
            TmpEntry("", canonical_root, "", 0.0, 0, ActionOutcome.ERROR, f"cannot read root: {exc.strerror}")
        )
        return result

    mounts = proc.mounts() if mounts_override is None else mounts_override
    mount_names = _mount_names_under(canonical_root, mounts)
    busy = proc.busy_entry_names(canonical_root) if busy_override is None else busy_override
    cutoff = age_hours * 3600.0

    for path in children:
        name = path.name

        def keep(
            keep_reason: TmpKeepReason,
            age: float = 0.0,
            detail: str | None = None,
            entry_name: str = name,
            entry_path: Path = path,
        ) -> None:
            result.entries.append(
                TmpEntry(
                    entry_name,
                    entry_path,
                    name_pattern(entry_name),
                    age,
                    0,
                    ActionOutcome.KEPT,
                    detail or keep_reason.value,
                    keep_reason,
                )
            )

        try:
            st = fs.lstat(path)
        except OSError:
            continue
        if st.uid != owner_uid:
            keep(TmpKeepReason.OTHER_OWNER)
            continue
        if is_protected(name, owner_uid, extra_protected_names):
            keep(TmpKeepReason.PROTECTED_NAME)
            continue
        if name in mount_names or st.dev != root_dev:
            keep(TmpKeepReason.MOUNT_POINT)
            continue
        if st.is_socket:
            keep(TmpKeepReason.SOCKET)
            continue
        if name in busy:
            keep(TmpKeepReason.IN_USE)
            continue
        if now - st.mtime < cutoff:
            keep(TmpKeepReason.RECENT, (now - st.mtime) / 3600.0)
            continue
        size, newest, problem_kind, problem_detail = inspect_tree(path, root_dev, st, fs)
        age = max(0.0, (now - newest) / 3600.0)
        if problem_kind is not None:
            keep(problem_kind, age, detail=problem_detail)
            continue
        if now - newest < cutoff:
            keep(TmpKeepReason.RECENT, age)
            continue

        pattern = name_pattern(name, _first_children(path, st, fs))
        if dry_run:
            result.entries.append(TmpEntry(name, path, pattern, age, size, ActionOutcome.WOULD_DELETE, "stale"))
            continue

        # Live TOCTOU recheck: verify identity, ownership, mtime, mounts, and active processes immediately before delete.
        live_busy = proc.busy_entry_names(canonical_root) if busy_override is None else busy_override
        if name in live_busy:
            keep(TmpKeepReason.IN_USE, age)
            continue
        live_mounts = proc.mounts() if mounts_override is None else mounts_override
        if name in _mount_names_under(canonical_root, live_mounts):
            keep(TmpKeepReason.MOUNT_POINT, age)
            continue
        try:
            live_st = fs.lstat(path)
        except OSError:
            continue
        if (
            live_st.uid != owner_uid
            or live_st.dev != root_dev
            or live_st.ino != st.ino
            or live_st.mode != st.mode
            or clock.now() - live_st.mtime < cutoff
        ):
            keep(TmpKeepReason.CHANGED_DURING_SWEEP, age)
            continue
        try:
            if live_st.is_dir:
                fs.rmtree(path, allow_readonly_retry=True)
            else:
                fs.unlink(path)
            result.entries.append(TmpEntry(name, path, pattern, age, size, ActionOutcome.DELETED, "stale"))
        except OSError as exc:
            result.entries.append(TmpEntry(name, path, pattern, age, 0, ActionOutcome.ERROR, str(exc)))
    return result


def _fmt_age(hours: float) -> str:
    return f"{hours:.0f}h" if hours < 48 else f"{hours / 24:.0f}d"


def format_summary(result: TmpSweepResult, *, limit: int = 30) -> list[str]:
    verb = "would remove" if result.dry_run else "removed"
    total = sum(e.bytes for e in result.removed)
    kept = ", ".join(f"{k}={v}" for k, v in result.kept_by_reason().items()) or "none"
    lines = [
        (
            f"TMP {result.root} (age >= {result.age_hours:g}h): {verb} {len(result.removed)} entries, "
            f"{total / 1e6:.1f} MB | kept: {kept} | errors={len(result.errors)}"
        )
    ]
    groups = result.groups()
    if groups:
        lines.append(f"  {'count':>6} {'MB':>9}  {'age':>9}  pattern")
        for group in groups[:limit]:
            age = f"{_fmt_age(float(group['min_age_hours']))}-{_fmt_age(float(group['max_age_hours']))}"
            lines.append(f"  {int(group['count']):>6} {int(group['bytes']) / 1e6:>9.1f}  {age:>9}  {group['pattern']}")
        if len(groups) > limit:
            rest = groups[limit:]
            lines.append(
                f"  {sum(int(g['count']) for g in rest):>6} {sum(int(g['bytes']) for g in rest) / 1e6:>9.1f}  "
                f"{'':>9}  ({len(rest)} more patterns)"
            )
    for err in result.errors[:10]:
        lines.append(f"  ERROR {err.path}: {err.reason}")
    return lines
