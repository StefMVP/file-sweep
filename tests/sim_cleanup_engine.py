"""Deterministic hermetic simulation of file-sweep cleanup, safety, TOCTOU, and retention invariants.

Runs the real domain engine (`CleanupEngine`, `SafetyEvaluator`, `scan_report_retention`,
`sweep_tmp_entries`) against an in-memory deterministic world driven by a seed and virtual clock.
Emits one JSON object per line with no wall-clock time, PIDs, temp paths, or memory addresses.
"""

from __future__ import annotations

import argparse
import json
import random
import stat as stat_mod
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from file_sweep.domain.config import (
    CacheRetentionPolicy,
    DockerPolicy,
    LiveRetentionPolicy,
    ReportRetentionPolicy,
    SessionPolicy,
    SweepConfig,
    TmpPolicy,
    TmpPressurePolicy,
    WorktreePolicy,
)
from file_sweep.domain.engine import CleanupEngine, EnginePorts
from file_sweep.domain.retention import DAY, report_id_for_path
from file_sweep.domain.safety import SafetyEvaluator
from file_sweep.domain.tmp_sweep import sweep_tmp_entries
from file_sweep.domain.types import (
    ActionOutcome,
    BranchRecord,
    ByteMeasure,
    DockerCacheSummary,
    DockerResourceKind,
    ExpiredReportCandidate,
    FileStat,
    FilesystemUsage,
    JobLiveState,
    LiveRetentionCandidate,
    LiveRetentionRuleKind,
    LiveStateStatus,
    MeasureSource,
    PinSnapshot,
    PinStoreError,
    SnapshotAvailability,
    SnapshotCandidate,
    SnapshotFormat,
    SnapshotLocality,
    SnapshotRecord,
    SnapshotScope,
    SnapshotUsage,
    TmpKeepReason,
    TmpPressureLevel,
    WorkspaceLiveState,
    WorktreeCandidate,
    WorktreeRecord,
)

BASE_EPOCH = 1_750_000_000.0
UID = 1000
ROOT_DEV = 42


def _emit(payload: dict[str, object]) -> None:
    print(json.dumps(payload, sort_keys=True, separators=(",", ":")))


def _fail(name: str, detail: str, *, seed: int) -> int:
    _emit({"detail": detail, "event": "invariant", "name": name, "seed": seed})
    return 1


class SimClock:
    def __init__(self, start: float = BASE_EPOCH) -> None:
        self._now = start
        self._mono = 100.0

    def advance(self, seconds: float) -> None:
        self._now += seconds
        self._mono += seconds

    def now(self) -> float:
        return self._now

    def monotonic(self) -> float:
        return self._mono


@dataclass
class SimNode:
    kind: str  # "dir" | "file" | "symlink" | "socket"
    mtime: float
    atime: float
    uid: int = UID
    dev: int = ROOT_DEV
    ino: int = 1
    content: bytes = b""
    target: str = ""


class SimFilesystem:
    """In-memory deterministic POSIX-like filesystem implementing FilesystemPort."""

    def __init__(self) -> None:
        self.nodes: dict[Path, SimNode] = {}
        self._next_ino = 1
        self.mutations: list[tuple[str, str]] = []
        self.tmpfs_caps: dict[Path, tuple[int, int]] = {}
        self.mkdir(Path("/"), mtime=BASE_EPOCH - 10 * DAY)

    def _alloc_ino(self) -> int:
        ino = self._next_ino
        self._next_ino += 1
        return ino

    def mkdir(self, path: Path, *, mtime: float, uid: int = UID, dev: int = ROOT_DEV) -> None:
        for parent in reversed(path.parents):
            if parent not in self.nodes:
                self.nodes[parent] = SimNode(kind="dir", mtime=mtime, atime=mtime, uid=uid, dev=dev, ino=self._alloc_ino())
        self.nodes[path] = SimNode(kind="dir", mtime=mtime, atime=mtime, uid=uid, dev=dev, ino=self._alloc_ino())

    def write_file(self, path: Path, content: bytes, *, mtime: float, uid: int = UID, dev: int = ROOT_DEV) -> None:
        if path.parent not in self.nodes:
            self.mkdir(path.parent, mtime=mtime, uid=uid, dev=dev)
        self.nodes[path] = SimNode(
            kind="file", mtime=mtime, atime=mtime, uid=uid, dev=dev, ino=self._alloc_ino(), content=content
        )

    def symlink(self, path: Path, target: Path, *, mtime: float, uid: int = UID) -> None:
        if path.parent not in self.nodes:
            self.mkdir(path.parent, mtime=mtime, uid=uid)
        self.nodes[path] = SimNode(
            kind="symlink", mtime=mtime, atime=mtime, uid=uid, dev=ROOT_DEV, ino=self._alloc_ino(), target=str(target)
        )

    def _resolve_raw(self, path: Path, *, depth: int = 0) -> Path:
        if depth > 16:
            raise OSError("symlink loop")
        parts = path.parts
        cur = Path("/")
        for part in parts[1:]:
            cur = cur / part
            node = self.nodes.get(cur)
            if node is not None and node.kind == "symlink":
                target = Path(node.target)
                cur = target if target.is_absolute() else (cur.parent / target)
                cur = self._resolve_raw(cur, depth=depth + 1)
        return cur

    def exists(self, path: Path) -> bool:
        return self._resolve_raw(path) in self.nodes

    def lexists(self, path: Path) -> bool:
        return path in self.nodes

    def is_dir(self, path: Path) -> bool:
        node = self.nodes.get(self._resolve_raw(path))
        return node is not None and node.kind == "dir"

    def is_file(self, path: Path) -> bool:
        node = self.nodes.get(self._resolve_raw(path))
        return node is not None and node.kind == "file"

    def is_symlink(self, path: Path) -> bool:
        node = self.nodes.get(path)
        return node is not None and node.kind == "symlink"

    def resolve(self, path: Path, *, strict: bool = False) -> Path:
        resolved = self._resolve_raw(path)
        if strict and resolved not in self.nodes:
            raise FileNotFoundError(path)
        return resolved

    def realpath(self, path: Path) -> Path:
        return self._resolve_raw(path)

    def readlink(self, path: Path) -> str:
        node = self.nodes.get(path)
        if node is None or node.kind != "symlink":
            raise OSError("not a symlink")
        return node.target

    def _make_stat(self, node: SimNode) -> FileStat:
        mode_map = {
            "dir": stat_mod.S_IFDIR | 0o755,
            "file": stat_mod.S_IFREG | 0o644,
            "symlink": stat_mod.S_IFLNK | 0o777,
            "socket": stat_mod.S_IFSOCK | 0o755,
        }
        size = len(node.content)
        blocks = max(1, (size + 511) // 512) if size else 0
        return FileStat(
            mode=mode_map[node.kind],
            uid=node.uid,
            size=size,
            blocks=blocks,
            dev=node.dev,
            ino=node.ino,
            nlink=1,
            atime=node.atime,
            mtime=node.mtime,
            ctime=node.mtime,
            mtime_ns=int(node.mtime * 1e9),
            ctime_ns=int(node.mtime * 1e9),
        )

    def lstat(self, path: Path) -> FileStat:
        node = self.nodes.get(path)
        if node is None:
            raise FileNotFoundError(path)
        return self._make_stat(node)

    def stat(self, path: Path) -> FileStat:
        resolved = self._resolve_raw(path)
        node = self.nodes.get(resolved)
        if node is None:
            raise FileNotFoundError(path)
        return self._make_stat(node)

    def iterdir(self, path: Path) -> tuple[Path, ...]:
        resolved = self._resolve_raw(path)
        if resolved not in self.nodes or self.nodes[resolved].kind != "dir":
            raise NotADirectoryError(path)
        return tuple(sorted(p for p in self.nodes if p != resolved and p.parent == resolved))

    def scandir_entries(self, path: Path) -> tuple[tuple[Path, FileStat], ...]:
        return tuple((child, self.lstat(child)) for child in self.iterdir(path))

    def read_bytes(self, path: Path) -> bytes:
        resolved = self._resolve_raw(path)
        node = self.nodes.get(resolved)
        if node is None or node.kind != "file":
            raise FileNotFoundError(path)
        return node.content

    def read_head(self, path: Path, size: int) -> bytes:
        return self.read_bytes(path)[:size]

    def read_text(self, path: Path) -> str:
        return self.read_bytes(path).decode("utf-8", errors="ignore")

    def iter_file_chunks(self, path: Path, chunk_size: int = 1 << 20) -> Iterator[bytes]:
        data = self.read_bytes(path)
        for idx in range(0, len(data), chunk_size):
            yield data[idx : idx + chunk_size]

    def observes_access(self, path: Path) -> bool:
        return True

    def current_uid(self) -> int:
        return UID

    def same_stat(self, left: FileStat, right: FileStat) -> bool:
        return left.ino == right.ino and left.dev == right.dev

    def same_file(self, left: Path, right: Path) -> bool:
        return self.same_stat(self.stat(left), self.stat(right))

    def disk_free_bytes(self, path: Path) -> int:
        return 100 * 1024**3

    def fs_free_points(self, paths: Iterable[Path]) -> dict[int, tuple[str, int]]:
        return {ROOT_DEV: ("/", 100 * 1024**3)}

    def fs_usage(self, path: Path) -> FilesystemUsage | None:
        resolved = self._resolve_raw(path)
        for mount, (total_bytes, total_inodes) in self.tmpfs_caps.items():
            if resolved == mount or resolved.is_relative_to(mount):
                used_nodes = [node for p, node in self.nodes.items() if p != mount and p.is_relative_to(mount)]
                used_inodes = len(used_nodes)
                used_bytes = sum(len(n.content) for n in used_nodes if n.kind == "file")
                return FilesystemUsage(
                    total_bytes=total_bytes,
                    avail_bytes=max(0, total_bytes - used_bytes),
                    total_inodes=total_inodes,
                    avail_inodes=max(0, total_inodes - used_inodes),
                    fstype="tmpfs",
                )
        return FilesystemUsage(
            total_bytes=100 * 1024**3,
            avail_bytes=90 * 1024**3,
            total_inodes=1_000_000,
            avail_inodes=950_000,
            fstype="btrfs",
        )

    def unlink(self, path: Path) -> None:
        self.mutations.append(("unlink", str(path)))
        if path not in self.nodes:
            raise FileNotFoundError(path)
        del self.nodes[path]

    def rmdir(self, path: Path) -> None:
        self.mutations.append(("rmdir", str(path)))
        if self.iterdir(path):
            raise OSError("directory not empty")
        del self.nodes[path]

    def rmtree(self, path: Path, *, allow_readonly_retry: bool = False) -> None:
        self.mutations.append(("rmtree", str(path)))
        to_remove = [p for p in list(self.nodes) if p == path or p.is_relative_to(path)]
        for p in to_remove:
            del self.nodes[p]


@dataclass
class SimProcess:
    mount_paths: list[Path] = field(default_factory=list)
    cwds: list[Path] = field(default_factory=list)
    busy_by_root: dict[Path, set[str]] = field(default_factory=dict)
    busy_on_recheck_by_root: dict[Path, set[str]] = field(default_factory=dict)
    busy_calls: dict[Path, int] = field(default_factory=dict)
    live_targets: list[Path] = field(default_factory=list)

    def mounts(self) -> tuple[Path, ...]:
        return tuple(self.mount_paths)

    def proc_cwds(self) -> tuple[Path, ...]:
        return tuple(self.cwds)

    def busy_entry_names(self, root: Path) -> frozenset[str]:
        count = self.busy_calls.get(root, 0) + 1
        self.busy_calls[root] = count
        names = set(self.busy_by_root.get(root, set()))
        if count >= 2:
            names.update(self.busy_on_recheck_by_root.get(root, set()))
        return frozenset(names)

    def live_symlink_targets(self, dirs: tuple[Path, ...]) -> tuple[Path, ...]:
        return tuple(self.live_targets)


class SimSizeMeasurer:
    def __init__(self, fs: SimFilesystem) -> None:
        self._fs = fs

    def measure(self, path: Path) -> ByteMeasure:
        if not self._fs.exists(path):
            return ByteMeasure(0, 0, MeasureSource.NONE)
        total = sum(
            len(node.content)
            for p, node in self._fs.nodes.items()
            if (p == path or p.is_relative_to(path)) and node.kind == "file"
        )
        return ByteMeasure(total, total, MeasureSource.BTRFS)


class SimGit:
    def __init__(self, fs: SimFilesystem) -> None:
        self._fs = fs
        self.worktrees: dict[Path, list[WorktreeRecord]] = {}
        self.trunks: dict[Path, str] = {}
        self.status_by_wt: dict[Path, list[str]] = {}
        self.landed_shas: set[str] = set()
        self.tracked_by_repo: dict[Path, list[str]] = {}
        self.mutations: list[tuple[str, str]] = []

    def worktree_list(self, repo: Path) -> tuple[WorktreeRecord, ...]:
        return tuple(self.worktrees.get(repo, ()))

    def origin_trunk(self, repo: Path) -> str | None:
        return self.trunks.get(repo)

    def git_common_dir(self, path: Path) -> Path:
        return path / ".git"

    def worktree_identity(self, path: Path) -> tuple[Path, Path, str]:
        for repo, recs in self.worktrees.items():
            for rec in recs:
                if rec.path == path:
                    return path, repo / ".git", rec.head
        raise RuntimeError("unknown worktree")

    def ls_files_flags(self, path: Path) -> tuple[str, ...]:
        return ()

    def ls_files_tracked(self, repo: Path, rel_path: str | None = None) -> tuple[str, ...]:
        tracked = self.tracked_by_repo.get(repo, [])
        if rel_path is None:
            return tuple(tracked)
        return tuple(t for t in tracked if t == rel_path or t.startswith(rel_path + "/"))

    def status_porcelain(self, path: Path) -> tuple[str, ...]:
        return tuple(self.status_by_wt.get(path, ()))

    def rev_list_not(self, repo: Path, head: str, not_ref: str) -> tuple[str, ...]:
        return () if head in self.landed_shas else (head,)

    def is_shallow(self, repo: Path) -> bool:
        return False

    def merged_branches(self, repo: Path, base_ref: str) -> tuple[BranchRecord, ...]:
        return ()

    def rev_parse_verify(self, repo: Path, ref: str) -> str:
        return "a" * 40

    def remove_worktree(self, repo: Path, path: Path) -> None:
        self.mutations.append(("remove_worktree", str(path)))
        self._fs.rmtree(path)
        self.worktrees[repo] = [r for r in self.worktrees.get(repo, []) if r.path != path]

    def delete_branch(self, repo: Path, branch_name: str) -> None:
        self.mutations.append(("delete_branch", branch_name))

    def verify_land_receipt(self, repo: Path, trunk: str, commit_sha: str) -> bool:
        return commit_sha in self.landed_shas


class SimDocker:
    def __init__(self) -> None:
        self.mutations: list[str] = []

    def available(self) -> bool:
        return True

    def resource_summary(self, resource: DockerResourceKind, idle_hours: int) -> DockerCacheSummary:
        return DockerCacheSummary(
            reclaimable_bytes=512 * 1024 * 1024,
            reason=f"unused Docker {resource.value} older than {idle_hours}h",
            root_path=Path(f"/sim/docker/{resource.value}"),
            age_filtered=True,
        )

    def prune_resource(self, resource: DockerResourceKind, idle_hours: int) -> None:
        self.mutations.append(f"prune:{resource.value}:{idle_hours}")

    def root_dir(self) -> Path | None:
        return Path("/sim/docker")


class SimSnapshots:
    def __init__(self) -> None:
        self.mutations: list[str] = []
        self.records: list[SnapshotRecord] = []
        self.heads: dict[str, str] = {}
        self.referenced_ids: set[str] = set()
        self.usage_error: str | None = None

    def sandbox_snapshot_usage(self) -> SnapshotUsage:
        if self.usage_error is not None:
            return SnapshotUsage(status=LiveStateStatus.UNREACHABLE, error=self.usage_error)
        return SnapshotUsage(status=LiveStateStatus.AVAILABLE, referenced_snapshot_ids=frozenset(self.referenced_ids))

    def list_snapshots(self) -> tuple[SnapshotRecord, ...]:
        return tuple(self.records)

    def group_head(self, group: str) -> str | None:
        return self.heads.get(group)

    def remove_snapshot(self, digest: str) -> None:
        self.mutations.append(digest)
        self.records = [r for r in self.records if r.digest != digest]


class SimPinStore:
    def __init__(self) -> None:
        self.ids: set[str] = set()
        self.paths: set[Path] = set()
        self.saved_ids: set[str] = set()
        self.saved_paths: set[Path] = set()
        self.fail_error: str | None = None

    def load_pins(
        self,
        pins_path: Path | None,
        pins_url: str | None,
        *,
        saved_path: Path | None = None,
        saved_url: str | None = None,
    ) -> PinSnapshot:
        if self.fail_error is not None:
            raise PinStoreError(self.fail_error)
        return PinSnapshot(
            ids=frozenset(self.ids),
            paths=frozenset(self.paths),
            saved_ids=frozenset(self.saved_ids),
            saved_paths=frozenset(self.saved_paths),
        )


class SimLiveState:
    def __init__(self) -> None:
        self.live_space_ids: set[str] = set()
        self.live_terminal_cwds: set[Path] = set()
        self.workspace_error: str | None = None
        self.active_job_ids: set[str] = set()
        self.job_db_error: str | None = None

    def live_workspace_state(
        self,
        spaces_cmd: tuple[str, ...],
        terminals_cmd: tuple[str, ...] = (),
    ) -> WorkspaceLiveState:
        if self.workspace_error is not None:
            return WorkspaceLiveState(status=LiveStateStatus.UNREACHABLE, error=self.workspace_error)
        return WorkspaceLiveState(
            status=LiveStateStatus.AVAILABLE,
            live_space_ids=frozenset(self.live_space_ids),
            live_terminal_cwds=frozenset(self.live_terminal_cwds),
        )

    def live_job_state(self, db_path: Path) -> JobLiveState:
        if self.job_db_error is not None:
            return JobLiveState(status=LiveStateStatus.UNREACHABLE, error=self.job_db_error)
        return JobLiveState(
            status=LiveStateStatus.AVAILABLE,
            active_job_ids=frozenset(self.active_job_ids),
        )


def run_simulation(seed: int) -> int:
    rng = random.Random(seed)
    clock = SimClock(BASE_EPOCH)
    fs = SimFilesystem()
    proc = SimProcess()
    sizer = SimSizeMeasurer(fs)
    git = SimGit(fs)
    docker = SimDocker()
    snapshots = SimSnapshots()
    pins = SimPinStore()
    live_state = SimLiveState()

    ports = EnginePorts(
        clock=clock,
        fs=fs,
        proc=proc,
        sizer=sizer,
        git=git,
        docker=docker,
        snapshots=snapshots,
        pins=pins,
        live_state=live_state,
    )
    engine = CleanupEngine(ports)

    home_root = Path("/sim/home")
    work_root = Path("/sim/work")
    repo = work_root / "app"
    reports_root = Path("/sim/reports")
    vault_root = Path("/sim/vault")
    tmp_root = Path("/sim/tmp")
    live_bin = Path("/sim/live-bin")
    ws_state_root = home_root / ".local" / "share" / "workspaces"
    job_artifacts_root = home_root / ".local" / "state" / "jobs" / "artifacts"
    job_db_path = home_root / ".local" / "state" / "jobs" / "jobs.db"
    mods_root = home_root / ".config" / "app" / "mods"
    layouts_root = home_root / ".config" / "app" / "layouts"

    old_ts = clock.now() - (40 + rng.randint(1, 20)) * DAY
    wt_idle_ts = clock.now() - (30 + rng.randint(1, 48)) * 3600

    # Set up repo and worktrees
    fs.mkdir(home_root, mtime=old_ts)
    fs.mkdir(repo / ".git", mtime=old_ts)
    wt_clean = repo / ".worktrees" / "wt-clean"
    wt_toctou = repo / ".worktrees" / "wt-toctou"
    wt_live = repo / ".worktrees" / "wt-live"
    wt_symlink = repo / ".worktrees" / "wt-link"
    outside_secret = Path("/sim/outside/precious")

    for wt in (wt_clean, wt_toctou, wt_live):
        fs.mkdir(wt, mtime=wt_idle_ts)
        fs.write_file(wt / "README.md", b"hello", mtime=wt_idle_ts)
    fs.mkdir(outside_secret, mtime=old_ts)
    fs.write_file(outside_secret / "data.txt", b"secret", mtime=old_ts)
    fs.symlink(wt_symlink, outside_secret, mtime=wt_idle_ts)
    proc.live_targets.append(wt_live)

    sha_clean = f"{seed:040x}"
    sha_toctou = f"{seed + 100:040x}"
    sha_live = f"{seed + 200:040x}"
    git.trunks[repo] = "refs/remotes/origin/main"
    git.landed_shas.update({sha_clean, sha_toctou, sha_live})
    git.worktrees[repo] = [
        WorktreeRecord(path=repo, head="0" * 40, branch="refs/heads/main"),
        WorktreeRecord(path=wt_clean, head=sha_clean, branch="refs/heads/feat-clean"),
        WorktreeRecord(path=wt_toctou, head=sha_toctou, branch="refs/heads/feat-toctou"),
        WorktreeRecord(path=wt_live, head=sha_live, branch="refs/heads/feat-live"),
    ]

    # Set up reports & vault
    fs.mkdir(reports_root, mtime=old_ts)
    fs.mkdir(vault_root, mtime=old_ts)
    rep_expired = reports_root / f"expired-{seed}"
    rep_toctou = reports_root / f"toctou-{seed}"
    rep_pinned = reports_root / f"pinned-{seed}"
    rep_saved = reports_root / f"saved-{seed}"
    for rdir in (rep_expired, rep_toctou, rep_pinned, rep_saved):
        fs.mkdir(rdir, mtime=old_ts)
        fs.write_file(rdir / "report.html", b"<title>report</title>", mtime=old_ts)
    pins.ids.add(report_id_for_path(rep_pinned / "report.html"))
    pins.saved_ids.add(report_id_for_path(rep_saved / "report.html"))

    # Set up tmp root
    fs.mkdir(tmp_root, mtime=old_ts)
    tmp_stale = tmp_root / f"stale-{seed}"
    tmp_busy = tmp_root / f"busy-{seed}"
    fs.write_file(tmp_stale, b"stale-data", mtime=wt_idle_ts)
    fs.write_file(tmp_busy, b"busy-data", mtime=wt_idle_ts)
    proc.busy_by_root[tmp_root] = {tmp_busy.name}

    # Set up live-protected workspace state, job artifacts, and legacy mods/layouts
    fs.mkdir(ws_state_root, mtime=old_ts)
    sp_live_id = f"sp{seed:04x}live"
    sp_dead_id = f"sp{seed:04x}dead"
    sp_toctou_id = f"sp{seed:04x}toctou"
    sp_fresh_id = f"sp{seed:04x}fresh"
    live_state.live_space_ids.add(sp_live_id)

    sp_live_dir = ws_state_root / sp_live_id
    sp_dead_dir = ws_state_root / sp_dead_id
    sp_dead_wake = ws_state_root / f"{sp_dead_id}.wake.json"
    sp_toctou_dir = ws_state_root / sp_toctou_id
    sp_fresh_dir = ws_state_root / sp_fresh_id
    fresh_ts = clock.now() - 2 * 3600
    for d, ts in ((sp_live_dir, old_ts), (sp_dead_dir, old_ts), (sp_toctou_dir, old_ts), (sp_fresh_dir, fresh_ts)):
        fs.mkdir(d, mtime=ts)
        fs.write_file(d / "state.md", b"space", mtime=ts)
    fs.write_file(sp_dead_wake, b"{}", mtime=old_ts)

    fs.mkdir(job_artifacts_root, mtime=old_ts)
    job_active_id = f"job-active-{seed}"
    job_old_id = f"job-old-{seed}"
    live_state.active_job_ids.add(job_active_id)
    job_active_dir = job_artifacts_root / job_active_id
    job_old_dir = job_artifacts_root / job_old_id
    fs.mkdir(job_active_dir, mtime=old_ts)
    fs.write_file(job_active_dir / "out.log", b"running", mtime=old_ts)
    fs.mkdir(job_old_dir, mtime=old_ts)
    fs.write_file(job_old_dir / "out.log", b"done", mtime=old_ts)

    fs.mkdir(mods_root, mtime=old_ts)
    fs.mkdir(layouts_root, mtime=old_ts)
    mod_ref_name = f"art-ref-{seed}"
    mod_stale_name = f"art-stale-{seed}"
    mod_toast_name = f"toast-edited-{seed}"
    mod_ref_dir = mods_root / mod_ref_name
    mod_stale_dir = mods_root / mod_stale_name
    mod_toast_dir = mods_root / mod_toast_name
    for md in (mod_ref_dir, mod_stale_dir, mod_toast_dir):
        fs.mkdir(md, mtime=old_ts)
        fs.write_file(md / "index.js", b"// mod", mtime=old_ts)
    fs.write_file(
        layouts_root / "main.json",
        json.dumps({"id": "root", "content": {"mod": mod_ref_name}}).encode(),
        mtime=old_ts,
    )

    # Snapshot group with head, rollback, sandbox-referenced old snap, TOCTOU snap, and eligible old snap
    snap_base = home_root / ".microsandbox" / "snapshots"
    snap_group = f"sim-app-{seed}-base"
    snap_group_root = snap_base / snap_group
    fs.mkdir(snap_group_root, mtime=old_ts)
    snap_specs = (
        ("snap_head", clock.now() - 1 * DAY),
        ("snap_rollback", clock.now() - 2 * DAY),
        ("snap_sandbox_ref", clock.now() - 25 * DAY),
        ("snap_toctou", clock.now() - 26 * DAY),
        ("snap_eligible", clock.now() - 27 * DAY),
    )
    for sid, ts in snap_specs:
        spath = snap_group_root / sid
        fs.mkdir(spath / "layers", mtime=ts)
        fs.write_file(spath / "snapshot.json", json.dumps({"root_disk": {"layout": "flat"}}).encode(), mtime=ts)
        fs.write_file(spath / "layers" / "root.raw", b"disk-image", mtime=ts)
        snapshots.records.append(
            SnapshotRecord(
                group=snap_group,
                snapshot_id=sid,
                artifact_path=spath,
                digest=f"sha256:{sid}-{seed}",
                descriptor_digest=f"desc:{sid}-{seed}",
                parent_digest="",
                created_at=ts,
                availability=SnapshotAvailability.READY,
                locality=SnapshotLocality.EMBEDDED,
                scope=SnapshotScope.DISK,
                fmt=SnapshotFormat.RAW,
            )
        )
    snapshots.heads[snap_group] = "snap_head"
    snapshots.referenced_ids.add("snap_sandbox_ref")

    cfg = SweepConfig(
        roots=(work_root,),
        live_link_dirs=(live_bin,),
        worktree=WorktreePolicy(idle_hours=24.0, prune_build_artifacts=True, prune_merged_branches=False),
        docker=DockerPolicy(
            resources=frozenset(
                {
                    DockerResourceKind.BUILD_CACHE,
                    DockerResourceKind.UNUSED_IMAGES,
                    DockerResourceKind.UNUSED_VOLUMES,
                }
            ),
            build_cache_idle_hours=168.0,
            images_days=7.0,
        ),
        sessions=SessionPolicy(enabled=False),
        tmp=TmpPolicy(enabled=True, root=tmp_root, age_hours=24.0),
        cache_retention=CacheRetentionPolicy(snapshot_groups=("*-base",), snapshot_days=10.0),
        report_retention=ReportRetentionPolicy(
            roots=(reports_root,),
            days=30.0,
            vault_roots=(vault_root,),
            pins_path=Path("/sim/pins.json"),
        ),
        live_retention=LiveRetentionPolicy(
            workspace_state_root=ws_state_root,
            workspace_state_grace_hours=24.0,
            workspace_live_cmd=("ws-cli", "ls"),
            job_artifacts_root=job_artifacts_root,
            job_artifacts_days=7.0,
            job_state_db=job_db_path,
            mods_root=mods_root,
            layouts_root=layouts_root,
        ),
        state_dir=Path("/sim/state"),
        workers=1,
    )
    guard = SafetyEvaluator(
        allowed_roots=cfg.all_allowed_roots(home=home_root),
        live_link_dirs=cfg.live_link_dirs,
        fs=fs,
        proc=proc,
    )

    # --- Phase 1: Dry-run MUST perform zero mutations ---
    scan = engine.scan(cfg, guard, home=home_root, measure_bytes=True, include_system_providers=True)
    _emit({"candidates": len(scan.candidates), "event": "scan", "phase": "dry_run", "seed": seed})
    for cand in scan.candidates:
        rec = engine.execute(cand, guard, config=cfg, home=home_root, dry_run=True, measure_bytes=True)
        if rec.action is not ActionOutcome.WOULD_DELETE:
            return _fail("dry_run_must_preview_only", f"got {rec.action} for {rec.path}", seed=seed)
    sweep_tmp_entries(tmp_root, fs=fs, proc=proc, clock=clock, age_hours=24.0, dry_run=True)

    if fs.mutations or git.mutations or docker.mutations or snapshots.mutations:
        return _fail(
            "dry_run_zero_mutation",
            f"mutations={len(fs.mutations)} git={len(git.mutations)} docker={len(docker.mutations)}",
            seed=seed,
        )

    # --- Phase 2: Symlink escape and live-link target MUST never be approved by SafetyEvaluator ---
    if guard.check_safe_to_delete(wt_symlink).is_safe:
        return _fail("symlink_must_be_rejected", "symlink worktree passed safety check", seed=seed)
    if guard.check_safe_to_delete(wt_live).is_safe:
        return _fail("live_link_must_be_protected", "live-linked worktree passed safety check", seed=seed)
    if any(
        c.path
        in (
            wt_live,
            wt_symlink,
            outside_secret,
            rep_pinned,
            rep_saved,
            sp_live_dir,
            sp_fresh_dir,
            job_active_dir,
            mod_ref_dir,
            snap_group_root / "snap_head",
            snap_group_root / "snap_rollback",
            snap_group_root / "snap_sandbox_ref",
        )
        for c in scan.candidates
    ):
        return _fail("protected_items_in_candidates", "protected item selected for deletion", seed=seed)

    # --- Phase 3: TOCTOU mutations after scan MUST block deletion during execute ---
    toctou_mode = seed % 3
    if toctou_mode == 0:
        # Worktree gets dirty after scan
        git.status_by_wt[wt_toctou] = [" M README.md"]
    elif toctou_mode == 1:
        # Worktree gets locked after scan
        git.worktrees[repo] = [
            WorktreeRecord(r.path, r.head, r.branch, locked=(r.path == wt_toctou or r.locked)) for r in git.worktrees[repo]
        ]
    else:
        # Worktree becomes busy after scan
        proc.busy_by_root.setdefault(repo / ".worktrees", set()).add(wt_toctou.name)

    # Report gets pinned, saved, OR linked in vault after scan
    report_toctou_mode = seed % 3
    if report_toctou_mode == 0:
        pins.ids.add(report_id_for_path(rep_toctou / "report.html"))
    elif report_toctou_mode == 1:
        pins.saved_ids.add(report_id_for_path(rep_toctou / "report.html"))
    else:
        fs.write_file(
            vault_root / "note.md",
            f"Keep [report](file://{rep_toctou / 'report.html'})\n".encode(),
            mtime=clock.now(),
        )

    # Workspace becomes live after scan (TOCTOU) and a sandbox starts referencing snap_toctou
    live_state.live_space_ids.add(sp_toctou_id)
    snapshots.referenced_ids.add("snap_toctou")

    for cand in scan.candidates:
        rec = engine.execute(cand, guard, config=cfg, home=home_root, dry_run=False, measure_bytes=True)
        if isinstance(cand, WorktreeCandidate) and cand.path == wt_toctou and rec.action is ActionOutcome.DELETED:
            return _fail("worktree_toctou_preserved", f"deleted wt_toctou under mode={toctou_mode}", seed=seed)
        if isinstance(cand, ExpiredReportCandidate) and cand.path == rep_toctou and rec.action is ActionOutcome.DELETED:
            return _fail("report_toctou_preserved", "deleted report after pin/vault reference added", seed=seed)
        if isinstance(cand, LiveRetentionCandidate) and cand.path == sp_toctou_dir and rec.action is ActionOutcome.DELETED:
            return _fail("workspace_toctou_preserved", "deleted sp_toctou_dir after space became live", seed=seed)
        if (
            isinstance(cand, SnapshotCandidate)
            and cand.path == snap_group_root / "snap_toctou"
            and rec.action is ActionOutcome.DELETED
        ):
            return _fail("snapshot_toctou_preserved", "deleted snap_toctou after sandbox started referencing it", seed=seed)

    if f"sha256:snap_sandbox_ref-{seed}" in snapshots.mutations:
        return _fail("sandbox_snapshot_deleted", "deleted snapshot referenced by sandbox", seed=seed)
    if f"sha256:snap_toctou-{seed}" in snapshots.mutations:
        return _fail("snapshot_toctou_deleted", "deleted snap_toctou despite TOCTOU sandbox reference", seed=seed)
    if f"sha256:snap_eligible-{seed}" not in snapshots.mutations:
        return _fail("eligible_snapshot_not_cleaned", "eligible old snapshot was not removed", seed=seed)
    if not all(f"prune:{r.value}:" in m for r in DockerResourceKind for m in [",".join(docker.mutations)]):
        return _fail("docker_resources_not_pruned", f"docker mutations={docker.mutations}", seed=seed)

    if not fs.exists(wt_toctou):
        return _fail("worktree_toctou_missing", "wt_toctou disappeared", seed=seed)
    if not fs.exists(rep_toctou):
        return _fail("report_toctou_missing", "rep_toctou disappeared", seed=seed)
    if not fs.exists(sp_toctou_dir):
        return _fail("workspace_toctou_missing", "sp_toctou_dir disappeared", seed=seed)
    if not fs.exists(sp_live_dir):
        return _fail("live_workspace_missing", "sp_live_dir deleted", seed=seed)
    if not fs.exists(sp_fresh_dir):
        return _fail("fresh_workspace_missing", "sp_fresh_dir deleted", seed=seed)
    if not fs.exists(job_active_dir):
        return _fail("active_job_missing", "job_active_dir deleted", seed=seed)
    if not fs.exists(mod_ref_dir):
        return _fail("referenced_mod_missing", "mod_ref_dir deleted", seed=seed)
    if not fs.exists(outside_secret / "data.txt"):
        return _fail("outside_secret_missing", "outside file deleted", seed=seed)
    if not fs.exists(rep_pinned / "report.html"):
        return _fail("pinned_report_missing", "pinned report deleted", seed=seed)
    if not fs.exists(rep_saved / "report.html"):
        return _fail("saved_report_missing", "saved report deleted", seed=seed)
    if fs.exists(wt_clean):
        return _fail("eligible_worktree_not_cleaned", "wt_clean was not cleaned", seed=seed)
    if fs.exists(rep_expired):
        return _fail("eligible_report_not_cleaned", "rep_expired was not cleaned", seed=seed)
    if fs.exists(sp_dead_dir) or fs.exists(sp_dead_wake):
        return _fail("eligible_workspace_not_cleaned", "dead workspace orphan was not cleaned", seed=seed)
    if fs.exists(job_old_dir):
        return _fail("eligible_job_artifact_not_cleaned", "aged job artifact was not cleaned", seed=seed)
    if fs.exists(mod_stale_dir) or fs.exists(mod_toast_dir):
        return _fail("eligible_legacy_mod_not_cleaned", "legacy unreferenced mod was not cleaned", seed=seed)

    # --- Phase 4: Fail-closed pin store fault injection ---
    rep_after_fault = reports_root / f"after-fault-{seed}"
    fs.mkdir(rep_after_fault, mtime=old_ts)
    fs.write_file(rep_after_fault / "report.html", b"<title>fault</title>", mtime=old_ts)
    pins.fail_error = "simulated pin file corruption"
    fault_scan = engine.scan(cfg, guard, home=home_root, measure_bytes=False, include_system_providers=True)
    if any(isinstance(c, ExpiredReportCandidate) for c in fault_scan.candidates):
        return _fail("fail_closed_pins_broken", "returned report candidates despite PinStoreError", seed=seed)
    if not fault_scan.errors:
        return _fail("fail_closed_pins_silent", "did not report error on PinStoreError", seed=seed)

    # --- Phase 5: Fail-closed live-state fault injection ---
    sp_fault_dir = ws_state_root / f"sp{seed:04x}fault"
    fs.mkdir(sp_fault_dir, mtime=old_ts)
    job_fault_dir = job_artifacts_root / f"job-fault-{seed}"
    fs.mkdir(job_fault_dir, mtime=old_ts)
    live_state.workspace_error = "simulated workspace daemon unreachable"
    live_state.job_db_error = "simulated job DB locked"
    live_fault_scan = engine.scan(cfg, guard, home=home_root, measure_bytes=False, include_system_providers=True)
    if any(
        isinstance(c, LiveRetentionCandidate)
        and c.rule_kind in (LiveRetentionRuleKind.ORPHANED_WORKSPACE_STATE, LiveRetentionRuleKind.AGED_JOB_ARTIFACT)
        for c in live_fault_scan.candidates
    ):
        return _fail("fail_closed_live_state_broken", "returned live-protected candidates despite unreachable state", seed=seed)
    if not any("Live workspace state unreachable" in e for e in live_fault_scan.errors):
        return _fail("fail_closed_workspace_silent", "did not report error when workspace state unreachable", seed=seed)
    if not any("Job state DB unreachable" in e for e in live_fault_scan.errors):
        return _fail("fail_closed_job_db_silent", "did not report error when job DB unreachable", seed=seed)

    # --- Phase 5b: Fail-closed Microsandbox sandbox-state fault injection ---
    snap_fault_path = snap_group_root / "snap_after_fault"
    fs.mkdir(snap_fault_path / "layers", mtime=old_ts)
    fs.write_file(snap_fault_path / "snapshot.json", json.dumps({"root_disk": {"layout": "flat"}}).encode(), mtime=old_ts)
    fs.write_file(snap_fault_path / "layers" / "root.raw", b"disk-image", mtime=old_ts)
    snapshots.records.append(
        SnapshotRecord(
            group=snap_group,
            snapshot_id="snap_after_fault",
            artifact_path=snap_fault_path,
            digest=f"sha256:snap_after_fault-{seed}",
            descriptor_digest=f"desc:snap_after_fault-{seed}",
            parent_digest="",
            created_at=clock.now() - 30 * DAY,
            availability=SnapshotAvailability.READY,
            locality=SnapshotLocality.EMBEDDED,
            scope=SnapshotScope.DISK,
            fmt=SnapshotFormat.RAW,
        )
    )
    snapshots.usage_error = "simulated msb inspect failure"
    snap_fault_scan = engine.scan(cfg, guard, home=home_root, measure_bytes=False, include_system_providers=True)
    if any(isinstance(c, SnapshotCandidate) for c in snap_fault_scan.candidates):
        return _fail("fail_closed_snapshots_broken", "returned snapshot candidates despite msb unreachable", seed=seed)
    if not any("Microsandbox sandbox state unreachable" in e for e in snap_fault_scan.errors):
        return _fail("fail_closed_snapshots_silent", "did not report error when msb unreachable", seed=seed)
    snapshots.usage_error = None

    # --- Phase 6: Tmp sweep preserves busy entry and deletes stale entry ---
    tmp_res = sweep_tmp_entries(tmp_root, fs=fs, proc=proc, clock=clock, age_hours=24.0, dry_run=False)
    if fs.exists(tmp_stale) or not fs.exists(tmp_busy):
        return _fail("tmp_sweep_boundary_broken", f"stale={fs.exists(tmp_stale)} busy={fs.exists(tmp_busy)}", seed=seed)

    # --- Phase 7: Tmpfs inode pressure relief + inner-container stale-child prune with live TOCTOU ---
    tmpfs_root = Path("/tmpfs-sim")
    fs.mkdir(tmpfs_root, mtime=old_ts)
    fs.tmpfs_caps[tmpfs_root] = (100 * 1024 * 1024, 50)
    six_h_ts = clock.now() - 6 * 3600.0
    fresh_ts = clock.now() - 60.0

    # Shared scratch container with fresh child, stale child, and TOCTOU child becoming busy right before delete
    nuget_lock = tmpfs_root / "NuGetScratchzed" / "lock"
    fs.mkdir(nuget_lock, mtime=fresh_ts)
    lock_fresh = nuget_lock / "ff00ee11dd22cc33bb44aa5599668877"
    lock_stale = nuget_lock / "a0b1c2d3e4f5061728394a5b6c7d8e9f"
    lock_toctou = nuget_lock / "102132435465768798a9bacbdcedfe0f"
    fs.write_file(lock_fresh, b"", mtime=fresh_ts)
    fs.write_file(lock_stale, b"", mtime=old_ts)
    fs.write_file(lock_toctou, b"", mtime=old_ts)
    proc.busy_on_recheck_by_root[nuget_lock] = {lock_toctou.name}

    # Inode hog (6h old, 22 inodes) + small 6h entry (1 inode) pushing tmpfs over 60% warn threshold (38/50 = 76%)
    hog_dir = tmpfs_root / f"inode-hog-{seed}"
    fs.mkdir(hog_dir, mtime=six_h_ts)
    for idx in range(21):
        fs.write_file(hog_dir / f"f{idx}", b"x", mtime=six_h_ts)
    small_6h = tmpfs_root / f"small-6h-{seed}.txt"
    fs.write_file(small_6h, b"keep-after-target", mtime=six_h_ts)
    # Pad active busy dir so baseline stays under 50% only after hog_dir is removed
    busy_pad = tmpfs_root / "busy-pad"
    fs.mkdir(busy_pad, mtime=six_h_ts)
    for idx in range(8):
        fs.write_file(busy_pad / f"p{idx}", b"b", mtime=six_h_ts)
    proc.busy_by_root.setdefault(tmpfs_root, set()).add("busy-pad")

    pressure_policy = TmpPressurePolicy(
        warn_pct=60.0,
        critical_pct=85.0,
        target_pct=50.0,
        elevated_age_hours=4.0,
        critical_age_hours=0.5,
    )
    p_res = sweep_tmp_entries(
        tmpfs_root,
        fs=fs,
        proc=proc,
        clock=clock,
        age_hours=24.0,
        dry_run=False,
        inner_prune_globs=("NuGetScratch*/lock",),
        pressure_policy=pressure_policy,
    )
    if fs.exists(lock_stale):
        return _fail("inner_prune_stale_not_deleted", "stale lock file inside shared scratch container survived", seed=seed)
    if not fs.exists(lock_fresh):
        return _fail("inner_prune_fresh_deleted", "fresh lock file inside shared scratch container was deleted", seed=seed)
    if not fs.exists(lock_toctou):
        return _fail("inner_prune_toctou_deleted", "lock file became busy before delete but was still removed", seed=seed)
    if fs.exists(hog_dir):
        return _fail("tmpfs_pressure_hog_not_reclaimed", "6h inode hog survived elevated tmpfs inode pressure", seed=seed)
    if not fs.exists(small_6h):
        return _fail("tmpfs_pressure_overshot_target", "small_6h deleted after tmpfs dropped below target_pct", seed=seed)
    if not fs.exists(busy_pad):
        return _fail("tmpfs_pressure_deleted_busy", "busy_pad deleted under tmpfs pressure", seed=seed)
    if p_res.pressure_after is None or p_res.pressure_after.level is not TmpPressureLevel.NORMAL:
        return _fail("tmpfs_pressure_not_relieved", f"after={p_res.pressure_after}", seed=seed)
    kept_reasons = {e.name: e.keep_reason for e in p_res.entries if e.action is ActionOutcome.KEPT}
    if kept_reasons.get(small_6h.name) is not TmpKeepReason.PRESSURE_TARGET_MET:
        return _fail("tmpfs_pressure_keep_reason", f"reason={kept_reasons.get(small_6h.name)}", seed=seed)

    _emit(
        {
            "event": "pass",
            "fs_mutations": len(fs.mutations),
            "git_mutations": len(git.mutations),
            "seed": seed,
            "tmp_removed": len(tmp_res.removed) + len(p_res.removed),
        }
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, required=True)
    args = ap.parse_args()
    return run_simulation(args.seed)


if __name__ == "__main__":
    raise SystemExit(main())
