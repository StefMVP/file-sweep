"""Disposable Git and Land contracts for worktree scans, dynamic artifact discovery, and removal."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

from file_sweep.cli import default_ports
from file_sweep.domain.config import BuildArtifactRule, SweepConfig, WorktreePolicy
from file_sweep.domain.engine import CleanupEngine
from file_sweep.domain.safety import SafetyEvaluator
from file_sweep.domain.types import ActionOutcome, CandidateKind


class WorktreeDetectionTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.repo = self.root / "repo"
        self.origin = self.root / "origin"
        self.run_cmd("git", "init", "--bare", "-b", "main", str(self.origin))
        self.run_cmd("git", "clone", str(self.origin), str(self.repo))
        ignored = [".worktrees/", ".land/", "node_modules/", "target/", "private/", ""]
        (self.repo / ".gitignore").write_text("\n".join(ignored), encoding="utf-8")
        self.commit(self.repo, "README", "seed")
        self.git(self.repo, "push", "origin", "main")
        self.ports = default_ports()
        self.engine = CleanupEngine(self.ports)
        self.guard = SafetyEvaluator(
            allowed_roots=(self.repo,),
            fs=self.ports.fs,
            proc=self.ports.proc,
            in_use_override=lambda _: False,
        )

    def run_cmd(self, *args: object) -> str:
        env = dict(
            os.environ,
            GIT_CONFIG_GLOBAL="/dev/null",
            GIT_CONFIG_NOSYSTEM="1",
            GIT_AUTHOR_NAME="Test",
            GIT_AUTHOR_EMAIL="test@example.com",
            GIT_COMMITTER_NAME="Test",
            GIT_COMMITTER_EMAIL="test@example.com",
        )
        proc = subprocess.run([str(a) for a in args], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        return proc.stdout.strip()

    def git(self, repo: Path, *args: object) -> str:
        return self.run_cmd("git", "-C", repo, *args)

    def commit(self, repo: Path, name: str, content: str) -> None:
        (repo / name).write_text(content, encoding="utf-8")
        self.git(repo, "add", ".")
        self.git(repo, "commit", "-m", name)

    def checkout(self, name: str) -> Path:
        path = self.repo / ".worktrees" / name
        self.git(self.repo, "worktree", "add", "-b", name, path, "origin/main")
        return path

    def scan(
        self,
        root: Path | None = None,
        idle: float = 0.0,
        branches: bool = False,
        artifact_rules: tuple[BuildArtifactRule, ...] | None = None,
    ):
        wt_policy = (
            WorktreePolicy(idle_hours=idle, prune_merged_branches=branches, artifact_rules=artifact_rules)
            if artifact_rules is not None
            else WorktreePolicy(idle_hours=idle, prune_merged_branches=branches)
        )
        cfg = SweepConfig(roots=(root or self.repo,), worktree=wt_policy)
        result = self.engine.scan(cfg, self.guard, home=self.root)
        self.assertEqual(result.errors, ())
        return result.candidates, result.kept

    def apply(
        self,
        candidate,
        guard: SafetyEvaluator | None = None,
        artifact_rules: tuple[BuildArtifactRule, ...] | None = None,
    ):
        wt_policy = (
            WorktreePolicy(idle_hours=0.0, artifact_rules=artifact_rules)
            if artifact_rules is not None
            else WorktreePolicy(idle_hours=0.0)
        )
        cfg = SweepConfig(roots=(self.repo,), worktree=wt_policy)
        return self.engine.execute(candidate, guard or self.guard, config=cfg, home=self.root, measure_bytes=False)

    def test_only_clean_landed_or_redundant_ignored_checkout_removed(self) -> None:
        same = self.checkout("same")
        notes = self.checkout("notes")
        private = self.checkout("private-cache")
        modified = self.checkout("modified")
        untracked = self.checkout("untracked")
        locked = self.checkout("locked")
        active = self.checkout("recent")
        self.checkout("merged")
        remote_topic = self.checkout("remote-topic")
        self.commit(remote_topic, "topic", "pushed only to feature")
        self.git(remote_topic, "push", "origin", "remote-topic")
        (modified / "README").write_text("edit", encoding="utf-8")
        (untracked / "space and\nnewline").write_text("draft", encoding="utf-8")
        (notes / "private").mkdir()
        (notes / "private" / "notes").write_text("keep", encoding="utf-8")
        for checkout in (self.repo, same, private):
            cache = checkout / "node_modules" / "pkg"
            cache.mkdir(parents=True)
            (cache / "payload").write_text("copy", encoding="utf-8")
        (private / "node_modules" / "pkg" / ".personal").write_text("unique", encoding="utf-8")
        self.git(self.repo, "worktree", "lock", locked)
        for p in (self.repo / ".worktrees").iterdir():
            if p != active:
                os.utime(p, (time.time() - 90000,) * 2)
        candidates, kept = self.scan(idle=24)
        self.assertEqual({c.path.name for c in candidates}, {"same", "merged"})
        self.assertEqual((kept.landed_with_ignored, kept.unpushed, kept.dirty, kept.active), (2, 1, 2, 2))
        for cand in candidates:
            self.assertIs(self.apply(cand).action, ActionOutcome.DELETED)
        self.assertEqual((self.repo / "node_modules/pkg/payload").read_text(encoding="utf-8"), "copy")
        self.assertEqual((private / "node_modules/pkg/.personal").read_text(encoding="utf-8"), "unique")
        self.assertTrue((untracked / "space and\nnewline").exists())
        self.assertTrue((notes / "private/notes").exists())

    def test_apply_rechecks_content_head_and_lock(self) -> None:
        path = self.checkout("topic")
        (candidate,) = self.scan()[0]
        self.git(self.repo, "worktree", "lock", path)
        self.assertIsNot(self.apply(candidate).action, ActionOutcome.DELETED)
        self.git(self.repo, "worktree", "unlock", path)
        (path / "private").mkdir()
        (path / "private" / "notes").write_text("unique", encoding="utf-8")
        self.assertIsNot(self.apply(candidate).action, ActionOutcome.DELETED)
        self.assertEqual((path / "private" / "notes").read_text(encoding="utf-8"), "unique")
        shutil.rmtree(path / "private")
        self.commit(path, "local", "unsubmitted")
        self.assertIsNot(self.apply(candidate).action, ActionOutcome.DELETED)
        self.assertTrue((path / "local").is_file())

    def test_scope_on_linked_checkout_and_intermediate_symlinks(self) -> None:
        linked = self.checkout("linked")
        sibling = self.checkout("sibling")
        self.git(self.repo, "branch", "unused")
        all_candidates, _ = self.scan(branches=True)
        scoped_guard = SafetyEvaluator(
            allowed_roots=(linked,),
            fs=self.ports.fs,
            proc=self.ports.proc,
            in_use_override=lambda _: False,
        )
        self.assertEqual(self.scan(root=linked, branches=True)[0], ())
        for cand in all_candidates:
            self.assertIsNot(self.apply(cand, scoped_guard).action, ActionOutcome.DELETED)
        self.git(self.repo, "show-ref", "--verify", "refs/heads/unused")
        self.assertTrue(sibling.exists())

    def test_symlinked_container_and_changed_build_parent(self) -> None:
        linked = self.checkout("linked")
        sibling = self.checkout("sibling")
        (linked / "README").write_text("dirty", encoding="utf-8")
        for base in (self.repo, linked):
            target = base / "crates/app/target"
            target.mkdir(parents=True)
            (target.parent / "Cargo.toml").touch()
            (target / "artifact").write_text("copy", encoding="utf-8")
        all_candidates, _ = self.scan()
        artifact = next(c for c in all_candidates if c.kind is CandidateKind.RUST_TARGET)
        (linked / "crates/app").rename(linked / "crates/original")
        outside = self.repo / "keep"
        (outside / "target").mkdir(parents=True)
        (outside / "Cargo.toml").touch()
        (outside / "target" / "unique").write_text("keep", encoding="utf-8")
        (linked / "crates/app").symlink_to(outside)
        self.assertFalse(any(c.path.resolve().is_relative_to(outside) for c in self.scan()[0]))
        self.assertIsNot(self.apply(artifact).action, ActionOutcome.DELETED)
        self.assertEqual((outside / "target/unique").read_text(encoding="utf-8"), "keep")
        wt_root = linked.parent
        moved = self.repo / "elsewhere"
        wt_root.rename(moved)
        (moved / "empty").mkdir()
        wt_root.symlink_to(moved)
        self.assertEqual(self.scan()[0], ())
        for cand in all_candidates:
            if cand.path == sibling:
                self.assertIsNot(self.apply(cand).action, ActionOutcome.DELETED)
        self.assertTrue((moved / "empty").is_dir())

    def test_apply_rechecks_open_files_and_assume_unchanged(self) -> None:
        wt = self.checkout("busy")
        (candidate,) = self.scan()[0]
        with (wt / "README").open():
            self.assertEqual(self.scan()[0], ())
            self.assertIsNot(self.apply(candidate).action, ActionOutcome.DELETED)
        self.git(wt, "update-index", "--assume-unchanged", "README")
        (wt / "README").write_text("hidden edit", encoding="utf-8")
        self.assertEqual(self.scan()[0], ())
        self.assertIsNot(self.apply(candidate).action, ActionOutcome.DELETED)
        self.assertEqual((wt / "README").read_text(encoding="utf-8"), "hidden edit")

    def test_scoped_cli_never_mutates_shared_refs_or_prunes_missing_sibling(self) -> None:
        linked = self.checkout("linked")
        sibling = self.checkout("sibling")
        missing = self.checkout("offline")
        shutil.rmtree(missing)
        self.git(self.repo, "branch", "unused")
        cfg = self.root / "test.toml"
        cfg.write_text(f'state_dir = "{self.root / "state"}"\n', encoding="utf-8")
        for cmd in (["audit"], ["clean", "--dry-run"], ["clean"]):
            data = json.loads(
                self.run_cmd(
                    sys.executable,
                    "-m",
                    "file_sweep.cli",
                    *cmd,
                    "--under",
                    linked,
                    "--config",
                    cfg,
                    "--idle-hours",
                    "0",
                    "--json",
                )
            )
            self.assertFalse(data["errors"])
            self.assertEqual(data.get("candidates", data.get("cleaned")), 0)
            self.assertTrue(sibling.exists())
            self.git(self.repo, "show-ref", "--verify", "refs/heads/unused")
        self.run_cmd(
            sys.executable,
            "-m",
            "file_sweep.cli",
            "clean",
            "--under",
            self.repo,
            "--config",
            cfg,
            "--idle-hours",
            "0",
            "--json",
        )
        self.assertIn(str(missing), self.git(self.repo, "worktree", "list", "--porcelain"))

    @unittest.skipUnless(shutil.which("land"), "Land integration requires the Land CLI")
    def test_real_land_single_batch_parent_history_and_forged_evidence(self) -> None:
        state = self.repo / ".land"
        xdg_cfg = self.root / "xdg-config"
        xdg_cfg.mkdir(exist_ok=True)
        land_env = dict(
            os.environ,
            XDG_CONFIG_HOME=str(xdg_cfg),
            GIT_CONFIG_GLOBAL="/dev/null",
            GIT_CONFIG_NOSYSTEM="1",
            GIT_AUTHOR_NAME="Test",
            GIT_AUTHOR_EMAIL="test@example.com",
            GIT_COMMITTER_NAME="Test",
            GIT_COMMITTER_EMAIL="test@example.com",
        )

        def land(*args: object) -> str:
            proc = subprocess.run(
                ["land", "--state-dir", str(state), *(str(a) for a in args)],
                capture_output=True,
                text=True,
                env=land_env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            return proc.stdout.strip()

        land(
            "init",
            "--repo",
            self.repo,
            "--remote",
            self.origin,
            "--no-gate-init",
            "--no-pre-submit",
            "--verify-cmd",
            "true",
            "--local-only",
        )
        cfg_file = state / "config.json"
        land_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
        land_cfg["pre_push_gate"] = "disabled"
        cfg_file.write_text(json.dumps(land_cfg, indent=2), encoding="utf-8")
        first = self.checkout("first")
        second = self.checkout("second")
        stacked = self.checkout("stacked")
        single = self.checkout("single")
        self.commit(single, "single", "single submission")
        self.commit(first, "first", "first submission")
        self.commit(second, "second", "second submission")
        self.commit(stacked, "unique-parent", "never submitted")
        self.commit(stacked, "tip", "submit only this delta")
        self.commit(self.repo, "trunk", "advance")
        self.git(self.repo, "push", "origin", "main")
        for item in (first, second):
            land("submit", "--repo", item, "--no-notify")
        land("run")
        rejected = subprocess.run(
            ["land", "--state-dir", str(state), "submit", "--repo", str(stacked), "--no-notify"],
            capture_output=True,
            text=True,
            env=land_env,
            check=False,
        )
        self.assertNotEqual(rejected.returncode, 0)
        land("submit", "--repo", single, "--no-notify")
        land("run")
        self.git(self.repo, "fetch", "origin")
        self.assertFalse((self.repo / "unique-parent").exists())
        with closing(sqlite3.connect(state / "queue.db")) as db:
            results = db.execute("SELECT id,commit_sha,landed_sha,batch_id FROM submissions ORDER BY id").fetchall()
        self.assertEqual(len(results), 3)
        self.assertEqual(results[0][3], results[1][3])
        self.assertNotEqual(results[0][3], results[2][3])
        for row, wt in zip(results, (first, second, single), strict=True):
            self.assertEqual(row[1], self.git(wt, "rev-parse", "HEAD"))
            self.assertNotEqual(row[1], row[2])
            self.git(self.repo, "merge-base", "--is-ancestor", row[2], "origin/main")
        trunk = self.git(self.repo, "rev-parse", "origin/main")
        self.git(self.repo, "update-ref", "refs/remotes/origin/main", self.git(first, "rev-parse", "HEAD^"))
        self.assertEqual(self.scan()[0], ())
        self.git(self.repo, "update-ref", "refs/remotes/origin/main", trunk)
        candidates, _ = self.scan()
        self.assertEqual({c.path for c in candidates}, {first, second, single})
        self.assertIs(self.apply(next(c for c in candidates if c.path == single)).action, ActionOutcome.DELETED)
        self.assertIs(self.apply(next(c for c in candidates if c.path == first)).action, ActionOutcome.DELETED)
        self.assertTrue((stacked / "unique-parent").exists())
        with closing(sqlite3.connect(state / "queue.db")) as db:
            db.execute("UPDATE submissions SET landed_sha=? WHERE id=?", (results[0][2], results[1][0]))
            db.commit()
        self.assertEqual(self.scan()[0], ())
        with closing(sqlite3.connect(state / "queue.db")) as db:
            db.execute("UPDATE submissions SET landed_sha=? WHERE id=?", (results[1][2], results[1][0]))
            db.commit()
        tip = results[1][2]
        mirror = state / "mirror.git"
        note = json.loads(self.git(mirror, "notes", "--ref=land-receipts", "show", tip))
        note["timestamp"] += 1
        self.git(mirror, "notes", "--ref=land-receipts", "add", "-f", "-m", json.dumps(note), tip)
        self.assertEqual(self.scan()[0], ())

    def test_sparse_candidate_and_legacy_cache_and_ledger(self) -> None:
        wt = self.checkout("sparse")
        (wt / "README").write_text("local change", encoding="utf-8")
        (wt / "Cargo.toml").touch()
        target = wt / "target"
        target.mkdir()
        payload = target / "sparse"
        with payload.open("wb") as fh:
            fh.truncate(128 << 20)
            fh.write(b"data")
        (self.repo / "target").mkdir()
        os.link(payload, self.repo / "target/sparse")
        db_dir = self.root / "state"
        cfg = self.root / "config.toml"
        cfg.write_text(f'state_dir = "{db_dir}"\n', encoding="utf-8")

        def run_cli(*args: object) -> dict:
            return json.loads(self.run_cmd(sys.executable, "-m", "file_sweep.cli", *args, "--config", cfg, "--json"))

        def audit() -> dict:
            result = run_cli("audit", "--under", self.repo, "--idle-hours", "0")
            self.assertEqual(result["errors"], [])
            (item,) = result["top"]
            self.assertEqual(item["path"], str(target))
            return item

        expected = int(self.run_cmd("du", "-sb", target).split()[0])
        item = audit()
        self.assertEqual(item["apparent_bytes"], expected)
        if shutil.which("btrfs"):
            extents = subprocess.run(
                ["btrfs", "filesystem", "du", "-s", "--raw", str(target)], capture_output=True, check=False
            )
            if extents.returncode == 0:
                total, exclusive = map(int, extents.stdout.splitlines()[1].split()[:2])
                self.assertLess(total, expected)
                self.assertEqual((item["size_basis"], item["exclusive_bytes"]), ("btrfs", exclusive))
        with closing(sqlite3.connect(db_dir / "ledger.db")) as db:
            db.execute("UPDATE stat_cache SET apparent_bytes=42, measure_source='btrfs' WHERE path=?", (str(target),))
            db.execute(
                "INSERT INTO runs (started_at,finished_at,mode,root,apparent_bytes_freed) VALUES (?,?, 'clean','older run',42)",
                (time.time(), time.time()),
            )
            db.commit()
        self.assertEqual(audit()["apparent_bytes"], expected)
        stats = run_cli("stats")
        self.assertEqual(
            (stats["legacy_size_runs"], stats["legacy_reported_bytes"], stats["apparent_bytes_freed"]), (1, 42, 42)
        )
        (candidate,) = self.scan()[0]
        (target / "notes").write_text("unique", encoding="utf-8")
        self.assertEqual(self.scan()[0], ())
        self.assertIsNot(self.apply(candidate).action, ActionOutcome.DELETED)
        self.assertEqual((target / "notes").read_text(encoding="utf-8"), "unique")

    def test_equivalent_squash_without_receipt_is_kept(self) -> None:
        path = self.checkout("looks-landed")
        self.commit(path, "a", "a")
        self.commit(path, "b", "b")
        self.git(self.repo, "merge", "--squash", "looks-landed")
        self.git(self.repo, "commit", "-m", "squash")
        self.git(self.repo, "push", "origin", "main")
        self.assertEqual(self.git(path, "rev-parse", "HEAD^{tree}"), self.git(self.repo, "rev-parse", "HEAD^{tree}"))
        self.assertEqual(self.scan()[0], ())

    def test_pure_pycache_and_cachedir_tag_are_cleanable_while_polluted_caches_are_kept(self) -> None:
        existing = (self.repo / ".gitignore").read_text(encoding="utf-8")
        self.commit(self.repo, ".gitignore", existing + "__pycache__/\n.ruff_cache/\n")
        self.git(self.repo, "push", "origin", "main")

        clean_pyc = self.checkout("clean-pyc")
        (clean_pyc / "pkg/__pycache__").mkdir(parents=True)
        (clean_pyc / "pkg/__pycache__/mod.cpython-312.pyc").write_bytes(b"\x00pyc")

        polluted_pyc = self.checkout("polluted-pyc")
        (polluted_pyc / "pkg/__pycache__").mkdir(parents=True)
        (polluted_pyc / "pkg/__pycache__/mod.cpython-312.pyc").write_bytes(b"\x00pyc")
        (polluted_pyc / "pkg/__pycache__/notes.txt").write_text("keep", encoding="utf-8")

        tagged_target = self.checkout("tagged-target")
        (tagged_target / "README").write_text("dirty so worktree stays, target is pruned", encoding="utf-8")
        (tagged_target / "Cargo.toml").write_text("[package]\nname='x'\n", encoding="utf-8")
        (tagged_target / "target/obj").mkdir(parents=True)
        (tagged_target / "target/CACHEDIR.TAG").write_text("Signature: 8a477f597d28d172789f06886806bc55\n", encoding="utf-8")
        (tagged_target / "target/obj/bin").write_bytes(b"elf")

        symlinked_target = self.checkout("symlinked-target")
        (symlinked_target / "README").write_text("dirty", encoding="utf-8")
        (symlinked_target / "Cargo.toml").write_text("[package]\nname='x'\n", encoding="utf-8")
        (symlinked_target / "target").mkdir()
        (symlinked_target / "target/CACHEDIR.TAG").write_text("Signature: 8a477f597d28d172789f06886806bc55\n", encoding="utf-8")
        (symlinked_target / "target/link").symlink_to(self.repo / "README")

        candidates, kept = self.scan()
        self.assertEqual({c.path for c in candidates}, {clean_pyc, tagged_target / "target"})
        self.assertEqual(kept.landed_with_ignored, 1)
        for cand in candidates:
            self.assertIs(self.apply(cand).action, ActionOutcome.DELETED)
        self.assertFalse(clean_pyc.exists())
        self.assertFalse((tagged_target / "target").exists())
        self.assertTrue((polluted_pyc / "pkg/__pycache__/notes.txt").exists())
        self.assertTrue((symlinked_target / "target/link").is_symlink())

    def test_custom_build_artifact_rule_cleans_tagged_dir_and_keeps_unique_dir(self) -> None:
        existing = (self.repo / ".gitignore").read_text(encoding="utf-8")
        self.commit(self.repo, ".gitignore", existing + "build/\n")
        self.git(self.repo, "push", "origin", "main")

        rules = (BuildArtifactRule(dir_name="build", marker_file="CMakeLists.txt", max_depth=1),)

        clean_wt = self.checkout("cmake-tagged")
        (clean_wt / "README").write_text("dirty so worktree stays", encoding="utf-8")
        (clean_wt / "CMakeLists.txt").write_text("project(demo)\n", encoding="utf-8")
        (clean_wt / "build").mkdir()
        (clean_wt / "build/CACHEDIR.TAG").write_text("Signature: 8a477f597d28d172789f06886806bc55\n", encoding="utf-8")
        (clean_wt / "build/app.o").write_bytes(b"obj")

        unique_wt = self.checkout("cmake-unique")
        (unique_wt / "README").write_text("dirty", encoding="utf-8")
        (unique_wt / "CMakeLists.txt").write_text("project(demo)\n", encoding="utf-8")
        (unique_wt / "build").mkdir()
        (unique_wt / "build/manual.txt").write_text("keep", encoding="utf-8")

        candidates, _ = self.scan(artifact_rules=rules)
        self.assertEqual([c.path for c in candidates], [clean_wt / "build"])
        self.assertIs(self.apply(candidates[0], artifact_rules=rules).action, ActionOutcome.DELETED)
        self.assertFalse((clean_wt / "build").exists())
        self.assertTrue((unique_wt / "build/manual.txt").exists())


if __name__ == "__main__":
    unittest.main()
