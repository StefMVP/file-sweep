"""SQLite WAL audit ledger and persistent stat/repo cache adapter."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from types import TracebackType
from typing import Any

from ..domain.types import ActionOutcome, CandidateKind, RunMode

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    finished_at REAL,
    mode TEXT NOT NULL,
    root TEXT NOT NULL,
    items_cleaned INTEGER NOT NULL DEFAULT 0,
    apparent_bytes_freed INTEGER NOT NULL DEFAULT 0,
    exclusive_bytes_freed INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS run_size_versions (
    run_id INTEGER PRIMARY KEY REFERENCES runs(id),
    version INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS free_space_receipts (
    run_id INTEGER PRIMARY KEY REFERENCES runs(id),
    filesystems_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    timestamp REAL NOT NULL,
    provider TEXT NOT NULL,
    kind TEXT NOT NULL,
    path TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    apparent_bytes INTEGER NOT NULL DEFAULT 0,
    exclusive_bytes INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS stat_cache (
    path TEXT PRIMARY KEY,
    mtime_ns INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    index_mtime_ns INTEGER NOT NULL DEFAULT 0,
    apparent_bytes INTEGER NOT NULL DEFAULT 0,
    exclusive_bytes INTEGER NOT NULL DEFAULT 0,
    measure_source TEXT NOT NULL DEFAULT 'none',
    is_dirty INTEGER,
    cached_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_cache (
    root TEXT PRIMARY KEY,
    root_mtime_ns INTEGER NOT NULL,
    repos_json TEXT NOT NULL,
    cached_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_provider ON events(provider, action);
"""


class SqliteSweepLedger:
    """Thread-safe SQLite WAL ledger implementing LedgerPort with context-manager lifecycle."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def __enter__(self) -> SqliteSweepLedger:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_cached_repos(
        self,
        root: Path,
        root_mtime_ns: int,
        *,
        max_age_sec: float = 21600.0,
    ) -> list[Path] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT root_mtime_ns, repos_json, cached_at FROM repo_cache WHERE root=?",
                (str(root),),
            ).fetchone()
        if not row:
            return None
        if int(row["root_mtime_ns"]) != root_mtime_ns:
            return None
        if time.time() - float(row["cached_at"]) > max_age_sec:
            return None
        try:
            paths = [Path(p) for p in json.loads(row["repos_json"])]
            return [p for p in paths if p.exists()]
        except (ValueError, OSError):
            return None

    def put_cached_repos(self, root: Path, root_mtime_ns: int, repos: list[Path]) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO repo_cache (root, root_mtime_ns, repos_json, cached_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(root) DO UPDATE SET
                     root_mtime_ns=excluded.root_mtime_ns,
                     repos_json=excluded.repos_json,
                     cached_at=excluded.cached_at""",
                (str(root), root_mtime_ns, json.dumps([str(r) for r in repos]), time.time()),
            )
            self._conn.commit()

    def get_stat_cache(
        self,
        path: Path,
        *,
        mtime_ns: int,
        ctime_ns: int,
        inode: int,
        index_mtime_ns: int = 0,
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM stat_cache WHERE path=?",
                (str(path),),
            ).fetchone()
        if not row:
            return None
        if (
            int(row["mtime_ns"]) != mtime_ns
            or int(row["ctime_ns"]) != ctime_ns
            or int(row["inode"]) != inode
            or int(row["index_mtime_ns"]) != index_mtime_ns
        ):
            return None
        return dict(row)

    def put_stat_cache(
        self,
        path: Path,
        *,
        mtime_ns: int,
        ctime_ns: int,
        inode: int,
        index_mtime_ns: int = 0,
        apparent_bytes: int = 0,
        exclusive_bytes: int = 0,
        measure_source: str = "none",
        is_dirty: bool | None = None,
    ) -> None:
        dirty_val = None if is_dirty is None else (1 if is_dirty else 0)
        with self._lock:
            self._conn.execute(
                """INSERT INTO stat_cache
                   (path, mtime_ns, ctime_ns, inode, index_mtime_ns,
                    apparent_bytes, exclusive_bytes, measure_source, is_dirty, cached_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(path) DO UPDATE SET
                     mtime_ns=excluded.mtime_ns,
                     ctime_ns=excluded.ctime_ns,
                     inode=excluded.inode,
                     index_mtime_ns=excluded.index_mtime_ns,
                     apparent_bytes=CASE WHEN excluded.measure_source != 'none' THEN excluded.apparent_bytes ELSE stat_cache.apparent_bytes END,
                     exclusive_bytes=CASE WHEN excluded.measure_source != 'none' THEN excluded.exclusive_bytes ELSE stat_cache.exclusive_bytes END,
                     measure_source=CASE WHEN excluded.measure_source != 'none' THEN excluded.measure_source ELSE stat_cache.measure_source END,
                     is_dirty=COALESCE(excluded.is_dirty, stat_cache.is_dirty),
                     cached_at=excluded.cached_at""",
                (
                    str(path),
                    mtime_ns,
                    ctime_ns,
                    inode,
                    index_mtime_ns,
                    apparent_bytes,
                    exclusive_bytes,
                    measure_source,
                    dirty_val,
                    time.time(),
                ),
            )
            self._conn.commit()

    def evict_stat_cache(self, path: Path) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM stat_cache WHERE path=?", (str(path),))
            self._conn.commit()

    def start_run(self, *, mode: RunMode, root: str) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO runs (started_at, mode, root) VALUES (?, ?, ?)",
                (time.time(), mode.value, root),
            )
            self._conn.execute("INSERT INTO run_size_versions VALUES (?, 2)", (cur.lastrowid,))
            self._conn.commit()
            if cur.lastrowid is None:
                raise RuntimeError("ledger insert returned no run id")
            return cur.lastrowid

    def record_event(
        self,
        *,
        run_id: int,
        provider: str,
        kind: str,
        path: str,
        action: str,
        reason: str = "",
        apparent_bytes: int = 0,
        exclusive_bytes: int = 0,
        duration_ms: int = 0,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO events
                   (run_id, timestamp, provider, kind, path, action, reason, apparent_bytes, exclusive_bytes, duration_ms)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (run_id, time.time(), provider, kind, path, action, reason, apparent_bytes, exclusive_bytes, duration_ms),
            )
            self._conn.commit()

    def finish_run(
        self,
        run_id: int,
        *,
        items_cleaned: int,
        apparent_bytes: int,
        exclusive_bytes: int,
        free_space_changes: list[dict[str, Any]] | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """UPDATE runs SET finished_at=?, items_cleaned=?, apparent_bytes_freed=?, exclusive_bytes_freed=?
                   WHERE id=?""",
                (time.time(), items_cleaned, apparent_bytes, exclusive_bytes, run_id),
            )
            if free_space_changes:
                self._conn.execute(
                    "INSERT INTO free_space_receipts VALUES (?, ?)",
                    (run_id, json.dumps(free_space_changes)),
                )
            self._conn.commit()

    def stats(self, *, days: int = 30) -> dict[str, Any]:
        cutoff = time.time() - days * 86400.0
        with self._lock:
            totals = self._conn.execute(
                """SELECT COUNT(*) AS runs,
                          COALESCE(SUM(items_cleaned), 0) AS items,
                          COALESCE(SUM(apparent_bytes_freed), 0) AS apparent_bytes,
                          COALESCE(SUM(exclusive_bytes_freed), 0) AS exclusive_bytes,
                          COUNT(*) - COUNT(version) AS legacy_runs,
                          COALESCE(SUM(CASE WHEN version IS NULL THEN apparent_bytes_freed END), 0) AS legacy_bytes
                   FROM runs LEFT JOIN run_size_versions ON run_size_versions.run_id = runs.id
                   WHERE started_at >= ? AND mode=? AND finished_at IS NOT NULL""",
                (cutoff, RunMode.CLEAN.value),
            ).fetchone()
            by_provider = [
                dict(r)
                for r in self._conn.execute(
                    """SELECT provider, kind, COUNT(*) AS count,
                              COALESCE(SUM(exclusive_bytes), 0) AS exclusive_bytes,
                              COALESCE(SUM(apparent_bytes), 0) AS apparent_bytes
                       FROM events JOIN runs ON runs.id = events.run_id
                       WHERE timestamp >= ? AND action=? AND runs.finished_at IS NOT NULL
                       GROUP BY provider, kind
                       ORDER BY exclusive_bytes DESC, apparent_bytes DESC, count DESC""",
                    (cutoff, ActionOutcome.DELETED.value),
                ).fetchall()
            ]
            receipts = [
                {"finished_at": row["finished_at"], "filesystems": json.loads(row["filesystems_json"])}
                for row in self._conn.execute(
                    """SELECT finished_at, filesystems_json FROM runs
                       JOIN free_space_receipts ON runs.id=free_space_receipts.run_id
                       WHERE started_at >= ? ORDER BY started_at DESC LIMIT 20""",
                    (cutoff,),
                )
            ]
            cache_entries = int(self._conn.execute("SELECT COUNT(*) FROM stat_cache").fetchone()[0])

        suggestions: list[str] = []
        for row in by_provider:
            observed = max(int(row["exclusive_bytes"]), int(row["apparent_bytes"]))
            if row["kind"] == CandidateKind.RUST_TARGET.value and observed >= 5 * 1024**3:
                suggestions.append(
                    f"Rust target/ caches accounted for {observed / (1024**3):.1f} GiB; "
                    "consider enabling sccache (RUSTC_WRAPPER=sccache) to cut disk use and rebuild time."
                )
        return {
            "window_days": days,
            "clean_runs": int(totals["runs"]),
            "legacy_size_runs": int(totals["legacy_runs"]),
            "legacy_reported_bytes": int(totals["legacy_bytes"]),
            "size_basis": "Recorded candidate totals. Older Btrfs records used total extents for apparent bytes.",
            "items_cleaned": int(totals["items"]),
            "apparent_bytes_freed": int(totals["apparent_bytes"]),
            "exclusive_bytes_freed": int(totals["exclusive_bytes"]),
            "free_space_receipts": receipts,
            "cache_entries": cache_entries,
            "by_provider": by_provider,
            "suggestions": suggestions,
        }
