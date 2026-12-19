"""Pure retention rules for cache dumps, local base snapshots, and protected reports."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, assert_never

from ..ports.protocols import (
    FilesystemPort,
    GitPort,
    PinStorePort,
    ProcessPort,
    SizeMeasurePort,
    SnapshotPort,
)
from .config import GROUP_NAME_RE, age_cutoff, expand_lexical_path
from .safety import SafetyEvaluator
from .types import (
    ByteMeasure,
    ExpiredReportCandidate,
    LiveStateStatus,
    MeasureSource,
    PinStoreError,
    ProtectionReason,
    SnapshotAvailability,
    SnapshotFormat,
    SnapshotLocality,
    SnapshotRecord,
    SnapshotScope,
)

DAY = 86400
DUMP_NAME_RE = re.compile(r".+\.dump(?:\.(?:gz|zst|xz|bz2))?", re.IGNORECASE)

VAULT_SCAN_EXTS = frozenset({".md", ".base", ".txt"})
VAULT_SKIP_DIRS = frozenset({".git", ".trash"})

REPORT_API_ID_RE = re.compile(r"/api/reports/([0-9a-fA-F]{12})(?:/raw)?\b")
REPORT_QUERY_ID_RE = re.compile(r"reports\?[^\s)\"'<>`]*\br=([0-9a-fA-F]{12})\b")
FILE_URL_RE = re.compile(r"file://(/[^\s)\"'<>\]#?`]+)")
TILDE_PATH_RE = re.compile(r"(~/[^\s)\"'<>\]#?`]+)")


def report_id_for_path(path: Path) -> str:
    """Stable 12-hex identifier matching sha256(abs_path)[:12]."""
    return hashlib.sha256(str(path).encode("utf-8")).hexdigest()[:12]


def expired_file(path: Path, cutoff: float, fs: FilesystemPort) -> bool:
    try:
        info = fs.lstat(path)
        return (
            info.is_reg
            and info.uid == fs.current_uid()
            and info.nlink == 1
            and max(info.atime, info.mtime, info.ctime) < cutoff
        )
    except OSError:
        return False


def dump_paths(roots: tuple[Path, ...], cutoff: float, fs: FilesystemPort) -> list[Path]:
    out: list[Path] = []
    for root in roots:
        if fs.is_dir(root) and not fs.is_symlink(root) and fs.resolve(root) == root and fs.observes_access(root):
            for path in fs.iterdir(root):
                if DUMP_NAME_RE.fullmatch(path.name) and expired_file(path, cutoff, fs):
                    out.append(path)
    return out


def snapshot_is_old(path: Path, cutoff: float, fs: FilesystemPort) -> bool:
    try:
        descriptor = json.loads(fs.read_bytes(path / "snapshot.json"))
        layer_dir = path / "layers"
        if fs.resolve(path) != path or fs.is_symlink(layer_dir) or descriptor["root_disk"]["layout"] != "flat":
            return False
        layers = fs.iterdir(layer_dir)
        return bool(layers) and all(layer.suffix == ".raw" and expired_file(layer, cutoff, fs) for layer in layers)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def select_group_snapshots(
    root: Path,
    members: list[SnapshotRecord],
    head: str,
    parents: frozenset[str],
    cutoff: float,
    fs: FilesystemPort,
    *,
    referenced_snapshot_ids: frozenset[str] = frozenset(),
) -> list[tuple[Path, str]]:
    ready_ids = {r.snapshot_id for r in members if r.availability is SnapshotAvailability.READY}
    if head not in ready_ids:
        return []
    alternatives = sorted(
        (r for r in members if r.snapshot_id != head and r.availability is SnapshotAvailability.READY),
        key=lambda r: r.created_at,
        reverse=True,
    )
    out: list[tuple[Path, str]] = []
    for row in alternatives[1:]:
        path = row.artifact_path
        if (
            row.snapshot_id not in referenced_snapshot_ids
            and row.locality is SnapshotLocality.EMBEDDED
            and row.scope is SnapshotScope.DISK
            and row.fmt is SnapshotFormat.RAW
            and row.digest not in parents
            and row.descriptor_digest not in parents
            and not row.parent_digest
            and path == root / row.snapshot_id
            and row.created_at < cutoff
            and not fs.lexists(path / ".keep")
            and snapshot_is_old(path, cutoff, fs)
        ):
            out.append((path, row.digest))
    return out


def expired_snapshots(
    group_patterns: tuple[str, ...],
    cutoff: float,
    *,
    snapshot_root_fn: Callable[[str], Path],
    snapshots: SnapshotPort,
    fs: FilesystemPort,
) -> tuple[list[tuple[Path, str, str]], list[str]]:
    if not group_patterns:
        return [], []
    usage = snapshots.sandbox_snapshot_usage()
    match usage.status:
        case LiveStateStatus.UNREACHABLE:
            return [], [f"Microsandbox sandbox state unreachable (fail-closed): {usage.error}"]
        case LiveStateStatus.AVAILABLE:
            pass
        case _ as unreachable:
            assert_never(unreachable)

    rows = snapshots.list_snapshots()
    parents = frozenset(r.parent_digest for r in rows if r.parent_digest)
    discovered_groups = sorted(
        {
            r.group
            for r in rows
            if r.group and GROUP_NAME_RE.fullmatch(r.group) and any(fnmatch.fnmatchcase(r.group, pat) for pat in group_patterns)
        }
    )
    out: list[tuple[Path, str, str]] = []
    for group in discovered_groups:
        root = snapshot_root_fn(group)
        members = [r for r in rows if r.group == group]
        if (
            len(members) < 3
            or not fs.is_dir(root)
            or fs.is_symlink(root)
            or fs.resolve(root) != root
            or fs.lexists(root / ".keep")
            or not fs.observes_access(root)
        ):
            continue
        head = snapshots.group_head(group)
        if not head:
            continue
        for path, digest in select_group_snapshots(
            root,
            members,
            head,
            parents,
            cutoff,
            fs,
            referenced_snapshot_ids=usage.referenced_snapshot_ids,
        ):
            out.append((path, group, digest))
    return out, []


# --- Protected report retention ---


@dataclass(frozen=True)
class ProtectedReport:
    path: Path
    root: Path
    reasons: tuple[str, ...]
    apparent_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "root": str(self.root),
            "reasons": list(self.reasons),
            "apparent_bytes": self.apparent_bytes,
        }


@dataclass
class ReportRetentionScan:
    candidates: list[ExpiredReportCandidate] = field(default_factory=list)
    protected: list[ProtectedReport] = field(default_factory=list)
    recent_count: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def protected_count(self) -> int:
        return len(self.protected)

    @property
    def protected_bytes(self) -> int:
        return sum(p.apparent_bytes for p in self.protected)

    @property
    def candidate_count(self) -> int:
        return len(self.candidates)

    @property
    def candidate_bytes(self) -> int:
        return sum(c.bytes_measure.apparent_bytes for c in self.candidates if c.bytes_measure)


def _overlaps_vault(path: Path, vault_roots: tuple[Path, ...], fs: FilesystemPort) -> bool:
    rp = fs.resolve(path)
    return any(rp == vr or rp.is_relative_to(vr) or vr.is_relative_to(rp) for vr in vault_roots)


def _strip_trailing_punct(raw: str) -> str:
    s = raw.strip()
    while s:
        last = s[-1]
        if last in ".,;:" or (last == ")" and s.count(")") > s.count("(")):
            s = s[:-1]
        else:
            break
    return s


def scan_vault_references(
    vault_roots: tuple[Path, ...],
    retention_roots: tuple[Path, ...],
    fs: FilesystemPort,
    *,
    home: Path,
) -> tuple[frozenset[str], frozenset[Path], list[str]]:
    """Read-only scan of note vaults for report IDs and paths pointing into retention roots."""
    ref_ids: set[str] = set()
    ref_paths: set[Path] = set()
    errors: list[str] = []
    resolved_roots = tuple(fs.resolve(r) for r in retention_roots)
    if not vault_roots or not resolved_roots:
        return frozenset(), frozenset(), errors

    root_prefixes = sorted({str(r) for r in resolved_roots}, key=len, reverse=True)
    abs_path_re = re.compile("(" + "|".join(re.escape(prefix) for prefix in root_prefixes) + r")(?:/[^\s)\"'<>\]#?`]+)?")

    def _record_path(raw: str) -> None:
        cleaned = _strip_trailing_punct(urllib.parse.unquote(raw))
        if not cleaned:
            return
        try:
            lexical = expand_lexical_path(cleaned, home=home)
            candidate = fs.resolve(lexical, strict=False)
        except OSError:
            return
        if any(candidate != root and candidate.is_relative_to(root) for root in resolved_roots):
            ref_paths.add(candidate)

    for vroot in vault_roots:
        vr = fs.resolve(vroot)
        if not fs.is_dir(vr):
            errors.append(f"configured vault root missing or unreadable (fail-closed): {vroot}")
            continue
        stack = [vr]
        while stack:
            cur = stack.pop()
            try:
                entries = fs.scandir_entries(cur)
            except OSError as exc:
                errors.append(f"vault scan error at {cur}: {exc}")
                continue
            for entry_path, st in entries:
                if st.is_symlink:
                    continue
                if st.is_dir:
                    if entry_path.name not in VAULT_SKIP_DIRS:
                        stack.append(entry_path)
                    continue
                if entry_path.suffix.lower() not in VAULT_SCAN_EXTS:
                    continue
                try:
                    text = fs.read_text(entry_path)
                except OSError as exc:
                    errors.append(f"vault read error at {entry_path}: {exc}")
                    continue
                for match in REPORT_API_ID_RE.finditer(text):
                    ref_ids.add(match.group(1).lower())
                for match in REPORT_QUERY_ID_RE.finditer(text):
                    ref_ids.add(match.group(1).lower())
                for match in FILE_URL_RE.finditer(text):
                    _record_path(match.group(1))
                for match in TILDE_PATH_RE.finditer(text):
                    _record_path(match.group(1))
                for match in abs_path_re.finditer(text):
                    _record_path(match.group(0))

    return frozenset(ref_ids), frozenset(ref_paths), errors


def _git_tracked_top_entries(root: Path, git: GitPort) -> set[str]:
    tracked = git.ls_files_tracked(root)
    names: set[str] = set()
    for rel in tracked:
        top_name = rel.split("/", 1)[0]
        if top_name:
            names.add(top_name)
    return names


def _walk_subdir_metadata(
    subdir: Path,
    *,
    now: float,
    pinned_ids: frozenset[str],
    pinned_paths: frozenset[Path],
    saved_ids: frozenset[str],
    saved_paths: frozenset[Path],
    note_ids: frozenset[str],
    note_paths: frozenset[Path],
    fs: FilesystemPort,
) -> tuple[float, int, list[str]]:
    reasons: list[str] = []
    seen_reasons: set[str] = set()

    def add_reason(reason: str) -> None:
        if reason not in seen_reasons:
            seen_reasons.add(reason)
            reasons.append(reason)

    try:
        newest_mtime = fs.lstat(subdir).mtime
    except OSError:
        newest_mtime = now
    total_bytes = 0

    if any(pp == subdir or pp.is_relative_to(subdir) for pp in pinned_paths):
        add_reason(ProtectionReason.PINNED.value)
    if any(sp == subdir or sp.is_relative_to(subdir) for sp in saved_paths):
        add_reason(ProtectionReason.SAVED.value)
    if any(np == subdir or np.is_relative_to(subdir) for np in note_paths):
        add_reason(ProtectionReason.REFERENCED_IN_VAULT.value)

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
            if fpath.suffix.lower() in (".html", ".htm"):
                rid = report_id_for_path(fpath)
                if rid in pinned_ids:
                    add_reason(ProtectionReason.PINNED.value)
                if rid in saved_ids:
                    add_reason(ProtectionReason.SAVED.value)
                if rid in note_ids:
                    add_reason(ProtectionReason.REFERENCED_IN_VAULT.value)

    return newest_mtime, total_bytes, reasons


def scan_report_retention(
    retention_roots: tuple[Path, ...],
    *,
    retention_days: float,
    vault_roots: tuple[Path, ...],
    pins_path: Path | None,
    pins_url: str | None,
    saved_path: Path | None = None,
    saved_url: str | None = None,
    guard: SafetyEvaluator,
    fs: FilesystemPort,
    proc: ProcessPort,
    git: GitPort,
    pin_store: PinStorePort,
    sizer: SizeMeasurePort | None,
    now: float,
    home: Path,
    measure_bytes: bool = False,
) -> ReportRetentionScan:
    """Scan configured report roots; fail closed if configured pin/saved sources, vaults, or git checks fail."""
    retention_days = age_cutoff("retention_days", retention_days, floor=1)
    result = ReportRetentionScan()
    if not retention_roots:
        return result

    cutoff = now - retention_days * DAY
    resolved_vaults = tuple(fs.resolve(v) for v in vault_roots)
    # Keep raw retention_roots unresolved so symlinked roots are rejected below.
    unique_roots = tuple(dict.fromkeys(retention_roots))

    try:
        pins = pin_store.load_pins(pins_path, pins_url, saved_path=saved_path, saved_url=saved_url)
    except PinStoreError as exc:
        result.errors.append(f"Report pin source failed (fail-closed): {exc}")
        return result

    note_ids, note_paths, vault_errors = scan_vault_references(resolved_vaults, unique_roots, fs, home=home)
    if vault_errors:
        result.errors.extend(vault_errors)
        return result

    mounts = proc.mounts()
    mount_strs = {str(m) for m in mounts}

    for root in unique_roots:
        if fs.is_symlink(root) or not fs.is_dir(root) or fs.resolve(root) != root:
            continue
        if _overlaps_vault(root, resolved_vaults, fs):
            continue

        try:
            git_tracked_top = _git_tracked_top_entries(root, git)
        except (OSError, RuntimeError) as exc:
            result.errors.append(f"{root}: git tracking check failed (fail-closed): {exc}")
            continue

        busy = proc.busy_entry_names(root)

        try:
            entries = sorted(fs.iterdir(root), key=lambda p: p.name)
        except OSError as exc:
            result.errors.append(f"{root}: {exc}")
            continue

        protected_top_files: dict[Path, list[str]] = {}
        protected_stems: list[tuple[str, tuple[str, ...]]] = []

        for entry in entries:
            if entry.name.startswith(".") or fs.is_symlink(entry) or not fs.is_file(entry):
                continue
            ep = fs.resolve(entry)
            if _overlaps_vault(ep, resolved_vaults, fs):
                continue
            reasons: list[str] = []
            if entry.name in git_tracked_top:
                reasons.append(ProtectionReason.GIT_TRACKED.value)
            is_html = entry.suffix.lower() in (".html", ".htm")
            if ep in pins.paths or (is_html and report_id_for_path(ep) in pins.ids):
                reasons.append(ProtectionReason.PINNED.value)
            if ep in pins.saved_paths or (is_html and report_id_for_path(ep) in pins.saved_ids):
                reasons.append(ProtectionReason.SAVED.value)
            if ep in note_paths or (is_html and report_id_for_path(ep) in note_ids):
                reasons.append(ProtectionReason.REFERENCED_IN_VAULT.value)
            if reasons:
                protected_top_files[ep] = reasons
                if entry.stem:
                    protected_stems.append((entry.stem, tuple(reasons)))

        for entry in entries:
            if entry.name.startswith(".") or fs.is_symlink(entry):
                continue
            try:
                st = fs.lstat(entry)
            except OSError:
                continue
            if not (st.is_dir or st.is_reg):
                continue
            ep = fs.resolve(entry)
            if _overlaps_vault(ep, resolved_vaults, fs):
                continue

            if st.is_dir:
                newest_mtime, approx_bytes, reasons = _walk_subdir_metadata(
                    ep,
                    now=now,
                    pinned_ids=pins.ids,
                    pinned_paths=pins.paths,
                    saved_ids=pins.saved_ids,
                    saved_paths=pins.saved_paths,
                    note_ids=note_ids,
                    note_paths=note_paths,
                    fs=fs,
                )
                if entry.name in git_tracked_top and ProtectionReason.GIT_TRACKED.value not in reasons:
                    reasons.insert(0, ProtectionReason.GIT_TRACKED.value)
                if not reasons:
                    for stem, stem_reasons in protected_stems:
                        if entry.name.startswith(stem):
                            reasons.append(f"{ProtectionReason.PROTECTED_SIBLING.value} ({', '.join(stem_reasons)})")
                            break
                if reasons:
                    result.protected.append(
                        ProtectedReport(path=ep, root=root, reasons=tuple(reasons), apparent_bytes=approx_bytes)
                    )
                    continue
                if not (newest_mtime < cutoff):
                    result.recent_count += 1
                    continue
                if (
                    entry.name in busy
                    or any(m.is_relative_to(ep) for m in mounts)
                    or not guard.check_safe_to_delete(ep).is_safe
                ):
                    continue
                bm = (
                    sizer.measure(ep)
                    if measure_bytes and sizer is not None
                    else ByteMeasure(approx_bytes, approx_bytes, MeasureSource.STAT)
                )
                age_h = round(max(0.0, (now - newest_mtime) / 3600.0), 1)
                result.candidates.append(
                    ExpiredReportCandidate(
                        path=ep,
                        root=root,
                        is_dir=True,
                        age_hours=age_h,
                        retention_days=retention_days,
                        reason=f"report older than {retention_days:g}d (not pinned, not saved, not referenced in notes, not git-tracked)",
                        bytes_measure=bm,
                    )
                )
            else:
                reasons = list(protected_top_files.get(ep, ()))
                if not reasons:
                    for stem, stem_reasons in protected_stems:
                        if entry.name.startswith(stem):
                            reasons.append(f"{ProtectionReason.PROTECTED_SIBLING.value} ({', '.join(stem_reasons)})")
                            break
                if reasons:
                    result.protected.append(ProtectedReport(path=ep, root=root, reasons=tuple(reasons), apparent_bytes=st.size))
                    continue
                if not (st.mtime < cutoff):
                    result.recent_count += 1
                    continue
                if entry.name in busy or str(ep) in mount_strs or not guard.check_safe_to_delete(ep).is_safe:
                    continue
                bm = (
                    sizer.measure(ep)
                    if measure_bytes and sizer is not None
                    else ByteMeasure(st.size, st.size, MeasureSource.STAT)
                )
                age_h = round(max(0.0, (now - st.mtime) / 3600.0), 1)
                result.candidates.append(
                    ExpiredReportCandidate(
                        path=ep,
                        root=root,
                        is_dir=False,
                        age_hours=age_h,
                        retention_days=retention_days,
                        reason=f"report older than {retention_days:g}d (not pinned, not saved, not referenced in notes, not git-tracked)",
                        bytes_measure=bm,
                    )
                )

    return result
