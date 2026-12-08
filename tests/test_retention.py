"""Retention policy unit and boundary checks for cache dumps and local base snapshots."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path

from file_sweep.adapters.config_io import load_config
from file_sweep.adapters.filesystem import LocalFilesystem
from file_sweep.domain.retention import dump_paths, expired_file, select_group_snapshots
from file_sweep.domain.types import SnapshotRecord


class RetentionTests(unittest.TestCase):
    def test_ten_day_policy_and_snapshot_floor_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.toml"
            config.write_text("cache_dump_days = 10\nsnapshot_days = 10\n", encoding="utf-8")
            policy = load_config(config)
            self.assertEqual(policy.cache_retention.dump_days, 10)
            self.assertEqual(policy.cache_retention.snapshot_days, 10)
            config.write_text("snapshot_days = 2\n", encoding="utf-8")
            self.assertEqual(load_config(config).cache_retention.snapshot_days, 10)
            config.write_text('cache_dump_roots = "~/.cache/not-a-list"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(config)

    def test_dump_retention_respects_access_time_and_ignores_symlinks(self) -> None:
        fs = LocalFilesystem()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            if not fs.observes_access(root):
                self.skipTest("filesystem does not record reads")
            dump = root / "scratch.dump.zst"
            dump.write_bytes(b"fixture")
            (root / "config.sql").write_bytes(b"fixture")
            (root / "linked.dump").symlink_to(dump)
            cutoff = time.time() + 10
            self.assertEqual(dump_paths((root,), cutoff, fs), [dump])
            os.utime(dump, (cutoff + 60, dump.stat().st_mtime))
            self.assertFalse(expired_file(dump, cutoff, fs))
            self.assertEqual(dump_paths((root,), cutoff, fs), [])

    def test_snapshot_rule_keeps_head_newest_rollback_and_referenced_or_accessed_layers(self) -> None:
        fs = LocalFilesystem()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            rows: list[SnapshotRecord] = []
            for day in range(1, 4):
                path = root / f"snap_{day}"
                (path / "layers").mkdir(parents=True)
                (path / "layers/root.raw").write_bytes(b"fixture")
                (path / "snapshot.json").write_text(json.dumps({"root_disk": {"layout": "flat"}}), encoding="utf-8")
                rows.append(
                    SnapshotRecord(
                        group="base",
                        snapshot_id=path.name,
                        artifact_path=path,
                        digest=f"digest-{day}",
                        descriptor_digest=f"desc-{day}",
                        parent_digest="",
                        created_at=datetime.fromisoformat(f"2026-01-0{day}T00:00:00+00:00").timestamp(),
                        availability="ready",
                        locality="embedded",
                        scope="disk",
                        fmt="raw",
                    )
                )
            cutoff = time.time() + 10
            old = root / "snap_1"
            expected = [(old, "digest-1")]
            self.assertEqual(select_group_snapshots(root, rows, "snap_3", frozenset(), cutoff, fs), expected)
            self.assertEqual(select_group_snapshots(root, rows, "snap_3", frozenset({"digest-1"}), cutoff, fs), [])
            self.assertEqual(select_group_snapshots(root, rows, "missing", frozenset(), cutoff, fs), [])
            layer = old / "layers/root.raw"
            os.utime(layer, (cutoff + 60, layer.stat().st_mtime))
            self.assertEqual(select_group_snapshots(root, rows, "snap_3", frozenset(), cutoff, fs), [])


if __name__ == "__main__":
    unittest.main()
