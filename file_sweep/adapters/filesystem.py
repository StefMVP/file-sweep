"""Local Linux filesystem, /proc process inspector, and GNU du / Btrfs size measurement adapters."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import stat
import subprocess
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from ..domain.tmp_sweep import top_entry_name
from ..domain.types import ByteMeasure, FileStat, FilesystemUsage, MeasureSource


def _to_file_stat(st: os.stat_result) -> FileStat:
    return FileStat(
        mode=st.st_mode,
        uid=st.st_uid,
        size=st.st_size,
        blocks=st.st_blocks,
        dev=st.st_dev,
        ino=st.st_ino,
        nlink=st.st_nlink,
        atime=st.st_atime,
        mtime=st.st_mtime,
        ctime=st.st_ctime,
        mtime_ns=st.st_mtime_ns,
        ctime_ns=st.st_ctime_ns,
    )


def _unescape_mount(path: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), path)


def read_mounts(mounts_file: Path = Path("/proc/self/mounts")) -> tuple[Path, ...]:
    try:
        lines = mounts_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ()
    out: list[Path] = []
    for line in lines:
        parts = line.split()
        if len(parts) >= 2:
            out.append(Path(_unescape_mount(parts[1])))
    return tuple(out)


def read_mount_fstype(path: Path, mounts_file: Path = Path("/proc/self/mounts")) -> str:
    """Return filesystem type (e.g. 'tmpfs', 'btrfs', 'ext4') for the longest mount prefix of path."""
    target = os.path.realpath(path)
    try:
        lines = mounts_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    best_len = -1
    best_type = ""
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        mount = _unescape_mount(parts[1])
        fstype = parts[2]
        if (target == mount or (mount == "/" and target.startswith("/")) or target.startswith(mount.rstrip("/") + "/")) and len(
            mount
        ) > best_len:
            best_len = len(mount)
            best_type = fstype
    return best_type


def _findmnt_targets() -> tuple[Path, ...]:
    try:
        proc = subprocess.run(
            ["findmnt", "--json", "--output", "TARGET"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            return read_mounts()
        data = json.loads(proc.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return read_mounts()

    targets: list[Path] = []

    def walk(nodes: list[dict]) -> None:
        for node in nodes:
            target = node.get("target")
            if target:
                targets.append(Path(target))
            walk(node.get("children", []))

    walk(data.get("filesystems", []))
    return tuple(targets)


class LocalFilesystem:
    """Real OS filesystem adapter with safe symlink and bounded read-only retry behavior."""

    def exists(self, path: Path) -> bool:
        return path.exists()

    def lexists(self, path: Path) -> bool:
        return os.path.lexists(path)

    def is_dir(self, path: Path) -> bool:
        return path.is_dir()

    def is_file(self, path: Path) -> bool:
        return path.is_file()

    def is_symlink(self, path: Path) -> bool:
        return path.is_symlink()

    def resolve(self, path: Path, *, strict: bool = False) -> Path:
        return path.resolve(strict=strict)

    def realpath(self, path: Path) -> Path:
        return Path(os.path.realpath(path))

    def readlink(self, path: Path) -> str:
        return os.readlink(path)

    def lstat(self, path: Path) -> FileStat:
        return _to_file_stat(os.lstat(path))

    def stat(self, path: Path) -> FileStat:
        return _to_file_stat(os.stat(path))

    def iterdir(self, path: Path) -> tuple[Path, ...]:
        return tuple(path.iterdir())

    def scandir_entries(self, path: Path) -> tuple[tuple[Path, FileStat], ...]:
        out: list[tuple[Path, FileStat]] = []
        with os.scandir(path) as it:
            for entry in it:
                st = entry.stat(follow_symlinks=False)
                out.append((Path(entry.path), _to_file_stat(st)))
        return tuple(out)

    def read_bytes(self, path: Path) -> bytes:
        return path.read_bytes()

    def read_head(self, path: Path, size: int) -> bytes:
        with path.open("rb") as fh:
            return fh.read(size)

    def read_text(self, path: Path) -> str:
        return path.read_text(encoding="utf-8", errors="ignore")

    def iter_file_chunks(self, path: Path, chunk_size: int = 1 << 20) -> Iterator[bytes]:
        with path.open("rb") as fh:
            while chunk := fh.read(chunk_size):
                yield chunk

    def observes_access(self, path: Path) -> bool:
        return not (os.statvfs(path).f_flag & getattr(os, "ST_NOATIME", 1024))

    def current_uid(self) -> int:
        return os.getuid()

    def same_stat(self, left: FileStat, right: FileStat) -> bool:
        return left.ino == right.ino and left.dev == right.dev

    def same_file(self, left: Path, right: Path) -> bool:
        return left.samefile(right)

    def disk_free_bytes(self, path: Path) -> int:
        return shutil.disk_usage(path).free

    def fs_free_points(self, paths: Iterable[Path]) -> dict[int, tuple[str, int]]:
        points: dict[int, tuple[str, int]] = {}
        for path in paths:
            try:
                stats = os.statvfs(path)
            except OSError:
                continue
            points.setdefault(stats.f_fsid, (str(path), stats.f_bavail * stats.f_frsize))
        return points

    def fs_usage(self, path: Path) -> FilesystemUsage | None:
        try:
            stats = os.statvfs(path)
        except OSError:
            return None
        return FilesystemUsage(
            total_bytes=stats.f_blocks * stats.f_frsize,
            avail_bytes=stats.f_bavail * stats.f_frsize,
            total_inodes=stats.f_files,
            avail_inodes=stats.f_favail,
            fstype=read_mount_fstype(path),
        )

    def unlink(self, path: Path) -> None:
        os.unlink(path)

    def rmdir(self, path: Path) -> None:
        path.rmdir()

    def rmtree(self, path: Path, *, allow_readonly_retry: bool = False) -> None:
        if not allow_readonly_retry:
            shutil.rmtree(path)
            return

        root_resolved = Path(os.path.realpath(path))

        def _retry_within_subtree(func: Callable[[str], object], target: str, exc: BaseException) -> None:
            if not isinstance(exc, PermissionError):
                raise exc
            target_path = Path(target)
            parent = target_path.parent
            # Never chmod outside the directory tree being removed (e.g. never chmod /tmp).
            if parent.is_relative_to(root_resolved):
                os.chmod(parent, stat.S_IRWXU)
            if target_path.is_dir() and not target_path.is_symlink() and target_path.is_relative_to(root_resolved):
                os.chmod(target_path, stat.S_IRWXU)
                shutil.rmtree(target_path, onexc=_retry_within_subtree)
            else:
                func(target)

        shutil.rmtree(path, onexc=_retry_within_subtree)


class LocalProcessInspector:
    """Inspect Linux /proc, mount tables, and live runtime symlink directories."""

    def __init__(self, *, proc_root: Path = Path("/proc"), mounts_file: Path = Path("/proc/self/mounts")) -> None:
        self._proc_root = proc_root
        self._mounts_file = mounts_file

    def mounts(self) -> tuple[Path, ...]:
        direct = read_mounts(self._mounts_file)
        if direct or self._mounts_file != Path("/proc/self/mounts"):
            return direct
        return _findmnt_targets()

    def proc_cwds(self) -> tuple[Path, ...]:
        if not self._proc_root.is_dir():
            return ()
        my_pid = str(os.getpid())
        cwds: list[Path] = []
        for entry in self._proc_root.iterdir():
            if not entry.name.isdigit() or entry.name == my_pid:
                continue
            try:
                cwds.append(Path(os.path.realpath(entry / "cwd")))
            except OSError:
                continue
        return tuple(cwds)

    def busy_entry_names(self, root: Path) -> frozenset[str]:
        root_s = str(root)
        busy: set[str] = set()

        def add(target: str) -> None:
            cleaned = target.removesuffix(" (deleted)")
            name = top_entry_name(cleaned, root_s)
            if name:
                busy.add(name)

        try:
            pids = [p for p in os.listdir(self._proc_root) if p.isdigit()]
        except OSError:
            pids = []
        for pid in pids:
            base = self._proc_root / pid
            for link in ("cwd", "root"):
                with contextlib.suppress(OSError):
                    add(os.readlink(base / link))
            try:
                fds = os.listdir(base / "fd")
            except OSError:
                fds = []
            for fd in fds:
                with contextlib.suppress(OSError):
                    add(os.readlink(base / "fd" / fd))
            try:
                with (base / "maps").open(encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        parts = line.split(None, 5)
                        if len(parts) == 6 and parts[5].startswith("/"):
                            add(parts[5].rstrip("\n"))
            except OSError:
                pass
        try:
            with (self._proc_root / "net" / "unix").open(encoding="utf-8", errors="replace") as fh:
                next(fh, None)
                for line in fh:
                    parts = line.rstrip("\n").split(None, 7)
                    if len(parts) == 8 and parts[7].startswith("/"):
                        add(parts[7])
        except OSError:
            pass
        return frozenset(busy)

    def live_symlink_targets(self, dirs: tuple[Path, ...]) -> tuple[Path, ...]:
        targets: list[Path] = []
        for folder in dirs:
            if folder.is_dir():
                for entry in folder.rglob("*"):
                    if entry.is_symlink():
                        try:
                            targets.append(Path(os.path.realpath(entry)))
                        except OSError:
                            continue
        return tuple(targets)


class LocalSizeMeasurer:
    """Measure apparent bytes with GNU du and exclusive extents with Btrfs when available."""

    def __init__(self) -> None:
        self._has_btrfs = shutil.which("btrfs") is not None

    def measure(self, path: Path) -> ByteMeasure:
        if not path.exists():
            return ByteMeasure(0, 0, MeasureSource.NONE)
        logical = subprocess.run(
            ["du", "--apparent-size", "--block-size=1", "--summarize", "--", str(path)],
            capture_output=True,
            timeout=30,
            check=False,
        )
        fields = logical.stdout.split(maxsplit=1)
        if logical.returncode or not fields or not fields[0].isdigit():
            return ByteMeasure(0, 0, MeasureSource.NONE)
        apparent = int(fields[0])
        if self._has_btrfs:
            extent = subprocess.run(
                ["btrfs", "filesystem", "du", "-s", "--raw", "--", str(path)],
                capture_output=True,
                timeout=30,
                check=False,
            )
            _, _, row = extent.stdout.partition(b"\n")
            columns = row.split(maxsplit=3)
            if extent.returncode == 0 and len(columns) >= 3 and all(n.isdigit() for n in columns[:3]):
                return ByteMeasure(apparent, int(columns[1]), MeasureSource.BTRFS)
        return ByteMeasure(apparent, 0, MeasureSource.DU)
