"""Bounded disk usage inventory adapter using GNU du, GNU stat, and atomic JSON cache."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import time
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any


def path_times(paths: Iterable[str | Path]) -> dict[str, dict[str, int | None]]:
    """Read inode times in batches. GNU stat reports zero for unsupported birth time."""
    unique_paths = list(dict.fromkeys(map(str, paths)))
    result: dict[str, dict[str, int | None]] = {}
    for offset in range(0, len(unique_paths), 256):
        proc = subprocess.run(
            ["stat", "--printf", r"%W\0%Y\0%X\0%n\0", "--", *unique_paths[offset : offset + 256]],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        fields = proc.stdout.split(b"\0")
        for created, modified, accessed, raw_path in zip(fields[0::4], fields[1::4], fields[2::4], fields[3::4], strict=False):
            result[os.fsdecode(raw_path)] = {
                "created": int(created) or None,
                "modified": int(modified),
                "accessed": int(accessed),
            }
    return result


def time_label(times: dict[str, int | None]) -> str:
    def label(value: int | None) -> str:
        return datetime.fromtimestamp(value).astimezone().isoformat(timespec="seconds") if value is not None else "Unknown"

    return " | ".join(f"{name} {label(times.get(name))}" for name in ("created", "modified", "accessed"))


def child_usage(root: Path) -> tuple[list[tuple[Path, int, int]], list[str]]:
    """Apparent bytes and newest modification time (any entry below) for each direct child of `root`."""
    proc = subprocess.run(
        ["du", "-x", "-a", "--max-depth=1", "--apparent-size", "-B1", "--time", "--time-style=+%s", "--null", "--", str(root)],
        capture_output=True,
        check=False,
    )
    errors = proc.stderr.decode(errors="replace").splitlines()
    if proc.returncode not in (0, 1):
        raise RuntimeError("du failed: " + " ".join(errors[:3]))
    rows: list[tuple[Path, int, int]] = []
    for record in proc.stdout.split(b"\0"):
        if not record:
            continue
        size, mtime, raw_path = record.split(b"\t", 2)
        path = Path(os.fsdecode(raw_path))
        if path != root:
            rows.append((path, int(size), int(mtime)))
    return rows, errors


def build_inventory(root: Path, state_dir: Path, refresh: bool) -> dict[str, Any]:
    resolved_root = root.resolve(strict=True)
    if not resolved_root.is_dir():
        raise ValueError(f"Inventory root must be a directory: {resolved_root}")
    st = resolved_root.stat()
    key = hashlib.sha256(os.fsencode(resolved_root) + f":{st.st_dev}:{st.st_ino}".encode()).hexdigest()
    cache = state_dir / f"inventory-v2-{key}.json"
    if not refresh:
        try:
            saved = json.loads(cache.read_bytes())
            if 0 <= time.time() - saved["measured_at"] < 86400:
                return dict(saved, cached=True)
        except (OSError, ValueError, KeyError, TypeError):
            pass

    started = time.time()
    proc = subprocess.run(
        ["du", "-x", "-a", "-B1", "--threshold=1048576", "--null", "--", resolved_root],
        capture_output=True,
        check=False,
    )
    errors = proc.stderr.decode(errors="replace").splitlines()
    if proc.returncode not in (0, 1) or (proc.returncode and not proc.stdout):
        raise RuntimeError("du failed: " + " ".join(errors[:3]))
    groups: dict[str, list[tuple[int, str]]] = {"files": [], "folders": []}
    for record in proc.stdout.split(b"\0"):
        if record:
            size, raw_path = record.split(b"\t", 1)
            path = Path(os.fsdecode(raw_path))
            if path != resolved_root:
                group = "folders" if path.is_dir() else "files"
                groups[group].append((int(size), str(path)))
    data: dict[str, Any] = {name: sorted(rows, reverse=True)[:20] for name, rows in groups.items()}
    data.update(min_bytes=1048576, root=str(resolved_root), measured_at=started, error_count=len(errors), errors=errors[:3])
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=state_dir, delete=False) as tmp:
            tmp_path = tmp.name
            json.dump(data, tmp)
        os.replace(tmp_path, cache)
    except Exception:
        if tmp_path is not None and os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    return dict(data, cached=False)
