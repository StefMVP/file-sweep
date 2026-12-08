"""Cleanup boundary checks with disposable directories and the real CLI (zero mocks)."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import nullcontext
from pathlib import Path

from file_sweep.adapters.clock import SystemClock
from file_sweep.adapters.config_io import load_config
from file_sweep.adapters.filesystem import LocalFilesystem, LocalProcessInspector
from file_sweep.adapters.ledger import SqliteSweepLedger
from file_sweep.cli import default_ports
from file_sweep.domain.engine import CleanupEngine
from file_sweep.domain.safety import SafetyEvaluator
from file_sweep.domain.tmp_sweep import sweep_tmp_entries
from file_sweep.domain.types import ActionOutcome, RunMode


class CleanupBoundaries(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = tempfile.TemporaryDirectory(prefix="sweep-")
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name).resolve()
        self.work = self.root / "work"
        self.work.mkdir()
        self.sessions = self.root / "agent-sessions"
        self.sessions.mkdir(parents=True)
        self.config = self.root / "config.toml"
        self.config.write_text(
            f'roots = ["{self.work}"]\nstate_dir = "{self.root / "state"}"\n'
            f"live_link_dirs = []\nprune_docker = false\nprune_tmp = false\n"
            f'prune_agent_sessions = true\nsession_roots = ["{self.sessions}"]\n',
            encoding="utf-8",
        )
        self.old = time.time() - 30 * 86400

    def run_clean(self, *args: str) -> dict:
        return json.loads(
            subprocess.check_output(
                [
                    sys.executable,
                    "-m",
                    "file_sweep.cli",
                    "clean",
                    "--config",
                    str(self.config),
                    "--json",
                    "--no-measure",
                    *args,
                ],
                env={**os.environ, "HOME": str(self.root)},
            )
        )

    def test_scoped_clean_keeps_global_hooks_outside_the_run(self) -> None:
        receipt = self.root / "hook-ran"
        with self.config.open("a", encoding="utf-8") as cfg:
            cfg.write(f'external_hooks = [{{name="fixture", command=["touch", "{receipt}"]}}]\n')
        self.run_clean("--under", str(self.work))
        self.assertFalse(receipt.exists())
        self.run_clean()
        self.assertTrue(receipt.exists())

    def test_session_cleanup_keeps_fresh_descendants_and_open_transcripts(self) -> None:
        recent = self.sessions / "year/month/today.jsonl"
        recent.parent.mkdir(parents=True)
        recent.write_text("active transcript", encoding="utf-8")
        opened = self.sessions / "open.jsonl"
        opened.write_text("open transcript", encoding="utf-8")
        stale = self.sessions / "old.jsonl"
        stale.write_text("expired", encoding="utf-8")
        for p in (recent.parents[1], opened, stale):
            os.utime(p, (self.old, self.old))
        with opened.open():
            self.run_clean()
        self.assertTrue(recent.is_file())
        self.assertTrue(opened.is_file())
        self.assertFalse(stale.exists())

    def test_tmp_preserves_live_socket_in_directory_with_spaces(self) -> None:
        directory = self.work / "shared space"
        directory.mkdir()
        with socket.socket(socket.AF_UNIX) as server:
            path = directory / "service"
            server.bind(str(path))
            os.utime(path, (self.old, self.old))
            os.utime(directory, (self.old, self.old))
            sweep_tmp_entries(
                self.work,
                fs=LocalFilesystem(),
                proc=LocalProcessInspector(),
                clock=SystemClock(),
                dry_run=False,
            )
            self.assertTrue(path.exists())

    def test_tmp_rejects_invalid_age_before_removal(self) -> None:
        fs = LocalFilesystem()
        proc = LocalProcessInspector()
        clock = SystemClock()
        for cutoff in (float("nan"), -1):
            with self.subTest(cutoff=cutoff):
                fresh = self.work / "fresh"
                fresh.write_text("active", encoding="utf-8")
                with self.assertRaises(ValueError):
                    sweep_tmp_entries(self.work, fs=fs, proc=proc, clock=clock, age_hours=cutoff, dry_run=False)
                self.assertTrue(fresh.exists())

    def test_invalid_policy_is_rejected_before_hooks_or_ledger_writes(self) -> None:
        receipt = self.root / "hook-ran"
        original = self.config.read_text(encoding="utf-8") + (
            f'external_hooks = [{{name="fixture", command=["touch", "{receipt}"]}}]\n'
        )
        cases = [
            (key, value, ["clean"])
            for key in ("idle_hours", "session_days", "tmp_age_hours", "cache_dump_days", "snapshot_days")
            for value in ("nan", "-1")
        ]
        for value in ("nan", "-1"):
            cases.extend(
                [
                    ("", value, ["clean", "--idle-hours", value]),
                    ("", value, ["clean", "--if-free-below-gib", value]),
                    ("", value, ["tmp", "--root", str(self.work), "--age-hours", value]),
                    ("", value, ["reports", "--days", value]),
                ]
            )
        for key, value, args in cases:
            with self.subTest(key=key, value=value, command=args[0]):
                self.config.write_text(original + (f"{key} = {value}\n" if key else ""), encoding="utf-8")
                result = subprocess.run(
                    [sys.executable, "-m", "file_sweep.cli", "--config", str(self.config), *args],
                    env={**os.environ, "HOME": str(self.root)},
                    capture_output=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(receipt.exists())
                self.assertFalse((self.root / "state").exists())

    def test_session_cleanup_keeps_redirected_roots(self) -> None:
        self.sessions.rmdir()
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        self.sessions.symlink_to(elsewhere, target_is_directory=True)
        transcript = elsewhere / "old.jsonl"
        transcript.write_text("outside the session root", encoding="utf-8")
        os.utime(transcript, (self.old, self.old))
        # Must stay protected end-to-end through load_config() and CLI without resolving away the symlink.
        self.run_clean()
        self.assertTrue(transcript.is_file())

    def test_session_changed_or_opened_after_audit_is_preserved(self) -> None:
        for name in ("updated", "opened"):
            package = self.sessions / name
            package.mkdir()
            transcript = package / "transcript"
            transcript.write_text("history", encoding="utf-8")
            for path in (transcript, package):
                os.utime(path, (self.old, self.old))
        cfg = load_config(self.config, home=self.root)
        ports = default_ports()
        engine = CleanupEngine(ports)
        guard = SafetyEvaluator(allowed_roots=cfg.all_allowed_roots(home=self.root), fs=ports.fs, proc=ports.proc)
        scan = engine.scan(cfg, guard, home=self.root, include_system_providers=True)
        self.assertEqual(scan.errors, ())
        self.assertEqual({item.path.name for item in scan.candidates}, {"updated", "opened"})
        for candidate in scan.candidates:
            transcript = candidate.path / "transcript"
            if candidate.path.name == "updated":
                transcript.touch()
            with transcript.open() if candidate.path.name == "opened" else nullcontext():
                result = engine.execute(candidate, guard, config=cfg, home=self.root, measure_bytes=False)
            self.assertIsNot(result.action, ActionOutcome.DELETED, result)
            self.assertTrue(transcript.exists())

    def test_stats_excludes_unfinished_runs_after_restart(self) -> None:
        db_path = self.root / "state" / "ledger.db"
        with SqliteSweepLedger(db_path) as ledger:
            completed = ledger.start_run(mode=RunMode.CLEAN, root=str(self.work))
            ledger.record_event(
                run_id=completed,
                provider="worktrees",
                kind="worktree_orphan",
                path="orphan",
                action="deleted",
            )
            ledger.finish_run(completed, items_cleaned=1, apparent_bytes=0, exclusive_bytes=0)
            unfinished = ledger.start_run(mode=RunMode.CLEAN, root=str(self.work))
            ledger.record_event(
                run_id=unfinished,
                provider="build_artifacts",
                kind="rust_target",
                path="target",
                action="deleted",
                exclusive_bytes=6 * 1024**3,
            )
        with SqliteSweepLedger(db_path) as ledger:
            stats = ledger.stats()
            self.assertEqual(stats["clean_runs"], 1)
            self.assertEqual(stats["items_cleaned"], 1)
            self.assertEqual([row["kind"] for row in stats["by_provider"]], ["worktree_orphan"])
            self.assertEqual(stats["suggestions"], [])


if __name__ == "__main__":
    unittest.main()
