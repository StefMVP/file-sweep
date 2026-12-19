"""Retention policy unit and boundary checks for cache dumps, base snapshots, Docker, and alert floor."""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path

from file_sweep import cli
from file_sweep.adapters.config_io import load_config
from file_sweep.adapters.docker import (
    DockerCliAdapter,
    idle_docker_bytes,
    idle_docker_image_bytes,
    idle_docker_volume_bytes,
)
from file_sweep.adapters.filesystem import LocalFilesystem
from file_sweep.adapters.microsandbox import MicrosandboxCliAdapter, extract_sandbox_snapshot_parents
from file_sweep.domain.retention import dump_paths, expired_file, expired_snapshots, select_group_snapshots
from file_sweep.domain.types import (
    DockerResourceKind,
    LiveStateStatus,
    SnapshotAvailability,
    SnapshotFormat,
    SnapshotLocality,
    SnapshotRecord,
    SnapshotScope,
    SnapshotUsage,
)


def _write_exe(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class _InMemorySnapshots:
    def __init__(
        self,
        rows: tuple[SnapshotRecord, ...],
        heads: dict[str, str],
        usage: SnapshotUsage,
    ) -> None:
        self._rows = rows
        self._heads = heads
        self._usage = usage

    def sandbox_snapshot_usage(self) -> SnapshotUsage:
        return self._usage

    def list_snapshots(self) -> tuple[SnapshotRecord, ...]:
        return self._rows

    def group_head(self, group: str) -> str | None:
        return self._heads.get(group)

    def remove_snapshot(self, digest: str) -> None:
        pass


class RetentionTests(unittest.TestCase):
    def test_ten_day_policy_and_snapshot_floor_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.toml"
            config.write_text(
                'cache_dump_days = 10\nsnapshot_days = 10\nsnapshot_groups = ["*-base"]\n'
                "prune_docker = true\ndocker_idle_hours = 168\nprune_docker_images = true\n"
                "docker_images_days = 7\nprune_docker_volumes = true\nmin_free_gib = 200\nalert_free_gib = 100\n",
                encoding="utf-8",
            )
            policy = load_config(config)
            self.assertEqual(policy.cache_retention.dump_days, 10)
            self.assertEqual(policy.cache_retention.snapshot_days, 10)
            self.assertEqual(policy.cache_retention.snapshot_groups, ("*-base",))
            self.assertEqual(
                policy.docker.resources,
                frozenset(
                    {DockerResourceKind.BUILD_CACHE, DockerResourceKind.UNUSED_IMAGES, DockerResourceKind.UNUSED_VOLUMES}
                ),
            )
            self.assertEqual(policy.docker.build_cache_idle_hours, 168.0)
            self.assertEqual(policy.alert_free_gib, 100.0)

            config.write_text("snapshot_days = 2\n", encoding="utf-8")
            self.assertEqual(load_config(config).cache_retention.snapshot_days, 10)

            for bad in (
                'cache_dump_roots = "~/.cache/not-a-list"\n',
                'snapshot_groups = ["../escape"]\n',
                "min_free_gib = 50\nalert_free_gib = 100\n",
            ):
                config.write_text(bad, encoding="utf-8")
                with self.assertRaises(ValueError, msg=bad):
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

    def test_snapshot_rule_keeps_head_newest_rollback_sandbox_parents_and_fails_closed(self) -> None:
        fs = LocalFilesystem()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            root = base / "app-1234-base"
            rows: list[SnapshotRecord] = []
            for day in range(1, 5):
                path = root / f"snap_{day}"
                (path / "layers").mkdir(parents=True)
                (path / "layers/root.raw").write_bytes(b"fixture")
                (path / "snapshot.json").write_text(json.dumps({"root_disk": {"layout": "flat"}}), encoding="utf-8")
                rows.append(
                    SnapshotRecord(
                        group="app-1234-base",
                        snapshot_id=path.name,
                        artifact_path=path,
                        digest=f"digest-{day}",
                        descriptor_digest=f"desc-{day}",
                        parent_digest="",
                        created_at=datetime.fromisoformat(f"2026-01-0{day}T00:00:00+00:00").timestamp(),
                        availability=SnapshotAvailability.READY,
                        locality=SnapshotLocality.EMBEDDED,
                        scope=SnapshotScope.DISK,
                        fmt=SnapshotFormat.RAW,
                    )
                )
            cutoff = time.time() + 10
            snap1 = root / "snap_1"
            snap2 = root / "snap_2"

            # Without sandbox refs, both snap_1 and snap_2 are eligible (snap_4=head, snap_3=newest rollback).
            self.assertEqual(
                select_group_snapshots(root, rows, "snap_4", frozenset(), cutoff, fs),
                [(snap2, "digest-2"), (snap1, "digest-1")],
            )
            # Sandbox referencing snap_2 protects ONLY snap_2; snap_1 remains eligible!
            self.assertEqual(
                select_group_snapshots(
                    root, rows, "snap_4", frozenset(), cutoff, fs, referenced_snapshot_ids=frozenset({"snap_2"})
                ),
                [(snap1, "digest-1")],
            )
            self.assertEqual(select_group_snapshots(root, rows, "snap_4", frozenset({"digest-1", "digest-2"}), cutoff, fs), [])
            self.assertEqual(select_group_snapshots(root, rows, "missing", frozenset(), cutoff, fs), [])

            # Wildcard group matching + fail-closed when sandbox state is unreachable.
            if fs.observes_access(root):
                ok_port = _InMemorySnapshots(
                    tuple(rows),
                    {"app-1234-base": "snap_4"},
                    SnapshotUsage(status=LiveStateStatus.AVAILABLE, referenced_snapshot_ids=frozenset({"snap_2"})),
                )
                matches, errs = expired_snapshots(
                    ("*-base",), cutoff, snapshot_root_fn=lambda g: base / g, snapshots=ok_port, fs=fs
                )
                self.assertEqual(errs, [])
                self.assertEqual(matches, [(snap1, "app-1234-base", "digest-1")])

                err_port = _InMemorySnapshots(
                    tuple(rows),
                    {"app-1234-base": "snap_4"},
                    SnapshotUsage(status=LiveStateStatus.UNREACHABLE, error="msb crashed"),
                )
                matches, errs = expired_snapshots(
                    ("*-base",), cutoff, snapshot_root_fn=lambda g: base / g, snapshots=err_port, fs=fs
                )
                self.assertEqual(matches, [])
                self.assertTrue(any("msb crashed" in e for e in errs))

            layer = snap1 / "layers/root.raw"
            os.utime(layer, (cutoff + 60, layer.stat().st_mtime))
            self.assertEqual(
                select_group_snapshots(
                    root, rows, "snap_4", frozenset(), cutoff, fs, referenced_snapshot_ids=frozenset({"snap_2"})
                ),
                [],
            )

    def test_microsandbox_cli_adapter_boundary_reads_running_and_stopped_parents_and_fails_closed(self) -> None:
        self.assertEqual(
            extract_sandbox_snapshot_parents(
                {"active_config": {"snapshot_parent": "snap_a"}, "config": {"snapshot_parent": "snap_b"}}
            ),
            frozenset({"snap_a", "snap_b"}),
        )
        old_path = os.environ.get("PATH", "")
        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td)
            msb = _write_exe(
                fake_bin / "msb",
                """#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if args[:1] == ["list"]:
    print(json.dumps([{"name": "vm-run", "status": "Running"}, {"name": "vm-stop", "status": "Stopped"}]))
elif args[:2] == ["inspect", "vm-run"]:
    print(json.dumps({"active_config": {"snapshot_parent": "snap_live"}, "config": {"snapshot_parent": "snap_live"}}))
elif args[:2] == ["inspect", "vm-stop"]:
    print(json.dumps({"active_config": None, "config": {"snapshot_parent": "snap_stopped"}}))
else:
    sys.exit(2)
""",
            )
            os.environ["PATH"] = f"{fake_bin}:{old_path}"
            try:
                usage = MicrosandboxCliAdapter().sandbox_snapshot_usage()
                self.assertIs(usage.status, LiveStateStatus.AVAILABLE)
                self.assertEqual(usage.referenced_snapshot_ids, frozenset({"snap_live", "snap_stopped"}))

                # Fail closed when msb inspect errors out.
                _write_exe(msb, "#!/bin/sh\necho 'boom' >&2\nexit 1\n")
                usage_err = MicrosandboxCliAdapter().sandbox_snapshot_usage()
                self.assertIs(usage_err.status, LiveStateStatus.UNREACHABLE)
            finally:
                os.environ["PATH"] = old_path

    def test_docker_byte_accounting_and_real_cli_prune_commands(self) -> None:
        now = 1_800_000_000.0
        cutoff = now - 168 * 3600
        old_iso = datetime.fromtimestamp(cutoff - 3600).astimezone().isoformat()
        fresh_iso = datetime.fromtimestamp(now - 3600).astimezone().isoformat()

        self.assertEqual(
            idle_docker_bytes(
                [
                    {"InUse": False, "Shared": True, "LastUsedAt": old_iso, "Size": 1000},
                    {"InUse": True, "Shared": False, "LastUsedAt": old_iso, "Size": 5000},
                    {"InUse": False, "Shared": False, "LastUsedAt": fresh_iso, "Size": 9000},
                ],
                cutoff,
            ),
            1000,
        )
        self.assertEqual(
            idle_docker_image_bytes(
                [
                    {"Containers": 0, "Created": cutoff - 10, "Size": 500, "SharedSize": 200, "Labels": {}},
                    {"Containers": 1, "Created": cutoff - 10, "Size": 900, "SharedSize": 0, "Labels": {}},
                    {"Containers": 0, "Created": cutoff - 10, "Size": 900, "SharedSize": 0, "Labels": {"keep": "true"}},
                    {"Containers": 0, "Created": now - 10, "Size": 900, "SharedSize": 0, "Labels": {}},
                ],
                cutoff,
            ),
            300,
        )
        self.assertEqual(
            idle_docker_volume_bytes(
                [
                    {"Labels": {"com.docker.volume.anonymous": ""}, "UsageData": {"RefCount": 0, "Size": 400}},
                    {"Labels": {"com.docker.volume.anonymous": ""}, "UsageData": {"RefCount": 1, "Size": 999}},
                    {"Labels": {}, "UsageData": {"RefCount": 0, "Size": 888}},  # named volume: must stay!
                    {"Labels": {"com.docker.volume.anonymous": "", "keep": "true"}, "UsageData": {"RefCount": 0, "Size": 777}},
                ]
            ),
            400,
        )

        old_path = os.environ.get("PATH", "")
        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td)
            log = fake_bin / "docker-calls.jsonl"
            _write_exe(
                fake_bin / "docker",
                f"""#!/usr/bin/env python3
import json, sys
with open({str(log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
""",
            )
            os.environ["PATH"] = f"{fake_bin}:{old_path}"
            try:
                adapter = DockerCliAdapter()
                adapter.prune_resource(DockerResourceKind.BUILD_CACHE, 168)
                adapter.prune_resource(DockerResourceKind.UNUSED_IMAGES, 168)
                adapter.prune_resource(DockerResourceKind.UNUSED_VOLUMES, 1)
            finally:
                os.environ["PATH"] = old_path

            calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(
                calls,
                [
                    ["builder", "prune", "--all", "--force", "--filter", "until=168h"],
                    ["image", "prune", "--all", "--force", "--filter", "until=168h", "--filter", "label!=keep=true"],
                    ["volume", "prune", "--force", "--filter", "label!=keep=true"],
                ],
            )

    def test_alert_free_gib_fails_loudly_when_free_space_stays_below_floor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "config.toml"
            cfg.write_text(
                f'roots = []\nprune_tmp = false\nstate_dir = "{root / "state"}"\nalert_free_gib = 999999999\n',
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["--config", str(cfg), "--json", "clean", "--no-measure"])
            self.assertEqual(rc, 1)
            out = json.loads(buf.getvalue())
            self.assertTrue(any("alert_free_gib" in e for e in out["errors"]))


if __name__ == "__main__":
    unittest.main()
