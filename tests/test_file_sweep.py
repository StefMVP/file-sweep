"""End-to-end tests for file-sweep safety evaluator, 24h idle policy, dynamic artifact discovery, and ledger."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from file_sweep import cli
from file_sweep.adapters.clock import SystemClock
from file_sweep.adapters.docker import DockerCliAdapter
from file_sweep.adapters.filesystem import LocalFilesystem, LocalProcessInspector, LocalSizeMeasurer
from file_sweep.adapters.git import GitCliAdapter
from file_sweep.adapters.ledger import SqliteSweepLedger
from file_sweep.adapters.live_state import CliSqliteLiveStateAdapter
from file_sweep.adapters.microsandbox import MicrosandboxCliAdapter
from file_sweep.adapters.pins import FileAndHttpPinStore
from file_sweep.domain.config import SweepConfig, WorktreePolicy
from file_sweep.domain.engine import CleanupEngine, EnginePorts
from file_sweep.domain.safety import SafetyEvaluator
from file_sweep.domain.types import ActionOutcome, CandidateKind, RunMode, SafetyVerdict


def _git(cwd: Path, *args: str) -> str:
    env = dict(
        os.environ,
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME="Test",
        GIT_AUTHOR_EMAIL="test@example.com",
        GIT_COMMITTER_NAME="Test",
        GIT_COMMITTER_EMAIL="test@example.com",
    )
    return subprocess.check_output(
        ["git", "-C", str(cwd), *args],
        text=True,
        env=env,
        stderr=subprocess.DEVNULL,
    ).strip()


class _FixedClock(SystemClock):
    def __init__(self, now_val: float) -> None:
        self._now = now_val

    def now(self) -> float:
        return self._now


def _make_engine(now_val: float | None = None) -> tuple[CleanupEngine, EnginePorts]:
    ports = EnginePorts(
        clock=_FixedClock(now_val) if now_val is not None else SystemClock(),
        fs=LocalFilesystem(),
        proc=LocalProcessInspector(),
        sizer=LocalSizeMeasurer(),
        git=GitCliAdapter(),
        docker=DockerCliAdapter(),
        snapshots=MicrosandboxCliAdapter(),
        pins=FileAndHttpPinStore(),
        live_state=CliSqliteLiveStateAdapter(),
    )
    return CleanupEngine(ports), ports


class FileSweepTests(unittest.TestCase):
    def _make_repo(self, tmp: Path) -> tuple[Path, Path]:
        origin = tmp / "origin.git"
        repo = tmp / "work" / "demo"
        subprocess.run(["git", "init", "--bare", "-b", "main", str(origin)], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(origin), str(repo)], check=True, capture_output=True)
        (repo / "README.md").write_text("hello\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        _git(repo, "push", "--no-verify", "-u", "origin", "main")
        return origin, repo

    def test_24h_policy_cleans_idle_merged_orphans_branches_and_dynamic_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _, repo = self._make_repo(tmp)
            now = time.time()
            old_ts = now - 26 * 3600
            fresh_ts = now - 2 * 3600

            wt_old_merged = repo / ".worktrees" / "old-merged"
            _git(repo, "worktree", "add", str(wt_old_merged), "-b", "feat/old-merged", "origin/main")

            wt_fresh_merged = repo / ".worktrees" / "fresh-merged"
            _git(repo, "worktree", "add", str(wt_fresh_merged), "-b", "feat/fresh-merged", "origin/main")

            # Dirty worktree with nested Rust target/ discovered dynamically (not hardcoded).
            wt_dirty = repo / ".worktrees" / "dirty-with-target"
            _git(repo, "worktree", "add", str(wt_dirty), "-b", "feat/dirty", "origin/main")
            (wt_dirty / "wip.txt").write_text("uncommitted\n", encoding="utf-8")
            nested_pkg = wt_dirty / "services" / "api"
            nested_pkg.mkdir(parents=True)
            (nested_pkg / "Cargo.toml").write_text("[package]\nname='api'\n", encoding="utf-8")
            rust_target = nested_pkg / "target"
            rust_target.mkdir()
            (rust_target / "big.rlib").write_bytes(b"0" * 4096)
            (repo / "services" / "api" / "target").mkdir(parents=True)
            os.link(rust_target / "big.rlib", repo / "services" / "api" / "target" / "big.rlib")

            wt_unpushed = repo / ".worktrees" / "unpushed"
            _git(repo, "worktree", "add", str(wt_unpushed), "-b", "feat/unpushed", "origin/main")
            (wt_unpushed / "local.txt").write_text("local\n", encoding="utf-8")
            _git(wt_unpushed, "add", ".")
            _git(wt_unpushed, "commit", "-m", "unpushed")

            wt_live = repo / ".worktrees" / "live-runtime"
            _git(repo, "worktree", "add", str(wt_live), "-b", "feat/live", "origin/main")
            live_bin = tmp / "live-bin"
            live_bin.mkdir()
            (live_bin / "my-tool").symlink_to(wt_live)

            orphan = repo / ".worktrees" / "orphan-dir"
            orphan.mkdir(parents=True)

            for p in (wt_old_merged, wt_dirty, rust_target, wt_unpushed, wt_live, orphan):
                os.utime(p, (old_ts, old_ts))
            os.utime(wt_fresh_merged, (fresh_ts, fresh_ts))

            cfg = SweepConfig(
                roots=(tmp / "work",),
                live_link_dirs=(live_bin,),
                worktree=WorktreePolicy(idle_hours=24.0, prune_build_artifacts=True, prune_merged_branches=True),
                state_dir=tmp / "state",
            )
            engine, ports = _make_engine(now)
            guard = SafetyEvaluator(
                allowed_roots=cfg.roots,
                live_link_dirs=cfg.live_link_dirs,
                fs=ports.fs,
                proc=ports.proc,
                in_use_override=lambda _: False,
            )
            scan = engine.scan(cfg, guard, home=tmp, measure_bytes=True)
            self.assertEqual(scan.errors, ())

            kinds = {c.kind for c in scan.candidates}
            self.assertIn(CandidateKind.WORKTREE_MERGED, kinds)
            self.assertIn(CandidateKind.WORKTREE_ORPHAN, kinds)
            self.assertIn(CandidateKind.RUST_TARGET, kinds)
            self.assertIn(CandidateKind.BRANCH_MERGED, kinds)

            for cand in scan.candidates:
                res = engine.execute(cand, guard, config=cfg, home=tmp, dry_run=False)
                self.assertIs(res.action, ActionOutcome.DELETED, res)

            self.assertFalse(wt_old_merged.exists())
            self.assertFalse(orphan.exists())
            self.assertFalse(rust_target.exists())
            self.assertTrue(wt_fresh_merged.exists())
            self.assertTrue(wt_dirty.exists())
            self.assertTrue((wt_dirty / "wip.txt").exists())
            self.assertTrue(wt_unpushed.exists())
            self.assertTrue(wt_live.exists())
            self.assertEqual(scan.kept.dirty, 1)
            self.assertEqual(scan.kept.unpushed, 1)

    def test_keep_personal_orphan_and_commit_ahead_of_pushed_branch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, repo = self._make_repo(root)
            wt = repo / ".worktrees" / "topic"
            _git(repo, "worktree", "add", str(wt), "-b", "topic")
            _git(wt, "push", "-u", "origin", "topic")
            _git(wt, "commit", "--allow-empty", "-m", "local commit")
            orphan = repo / ".worktrees" / "notes"
            orphan.mkdir()
            (orphan / "draft").write_text("keep", encoding="utf-8")

            cfg = SweepConfig(roots=(repo,), worktree=WorktreePolicy(idle_hours=0.0))
            engine, ports = _make_engine()
            guard = SafetyEvaluator(
                allowed_roots=(repo,),
                fs=ports.fs,
                proc=ports.proc,
                in_use_override=lambda _: False,
            )
            scan = engine.scan(cfg, guard, home=root)
            self.assertEqual(scan.errors, ())
            self.assertFalse({wt, orphan} & {c.path for c in scan.candidates})

            _git(repo, "branch", "behind")
            _git(repo, "update-ref", "refs/remotes/origin/behind", "HEAD~0")
            _git(repo, "branch", "--set-upstream-to=origin/behind", "behind")
            _git(repo, "commit", "--allow-empty", "-m", "advance main")
            _git(repo, "branch", "-f", "behind", "HEAD")
            _git(repo, "push", "origin", "main")
            scan2 = engine.scan(cfg, guard, home=root)
            self.assertEqual(scan2.errors, ())
            self.assertNotIn("behind", {c.branch_name for c in scan2.candidates})

    def test_safety_evaluator_returns_explicit_verdicts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            allowed = tmp / "allowed"
            outside = tmp / "outside"
            allowed.mkdir()
            outside.mkdir()
            inside = allowed / "item"
            inside.mkdir()
            real_sub = allowed / "real_dir"
            (real_sub / "nested").mkdir(parents=True)
            link_dir = allowed / "link_dir"
            link_dir.symlink_to(real_sub)
            link = allowed / "sym"
            link.symlink_to(inside)

            fs = LocalFilesystem()
            proc = LocalProcessInspector()
            guard = SafetyEvaluator(
                allowed_roots=(allowed,),
                fs=fs,
                proc=proc,
                in_use_override=lambda p: p == inside.resolve(),
            )
            out_check = guard.check_safe_to_delete(outside)
            self.assertFalse(out_check.is_safe)
            self.assertIs(out_check.verdict, SafetyVerdict.OUTSIDE_ROOTS)

            sym_check = guard.check_safe_to_delete(link)
            self.assertFalse(sym_check.is_safe)
            self.assertIs(sym_check.verdict, SafetyVerdict.IS_SYMLINK)

            # Intermediate symlink pointing to another directory inside allowed_roots MUST be rejected!
            inter_check = guard.check_safe_to_delete(link_dir / "nested")
            self.assertFalse(inter_check.is_safe)
            self.assertIs(inter_check.verdict, SafetyVerdict.IS_SYMLINK)

            in_check = guard.check_safe_to_delete(inside)
            self.assertFalse(in_check.is_safe)
            self.assertIs(in_check.verdict, SafetyVerdict.IN_USE)

    def test_ledger_records_stats_and_rust_target_suggestion(self) -> None:
        with tempfile.TemporaryDirectory() as td, SqliteSweepLedger(Path(td) / "ledger.db") as db:
            rid = db.start_run(mode=RunMode.CLEAN, root="/tmp/work")
            six_gib = 6 * 1024**3
            db.record_event(
                run_id=rid,
                provider="build_artifacts",
                kind="rust_target",
                path="/tmp/work/a/target",
                action="deleted",
                apparent_bytes=six_gib,
                exclusive_bytes=six_gib,
            )
            db.finish_run(rid, items_cleaned=1, apparent_bytes=six_gib, exclusive_bytes=six_gib)
            st = db.stats(days=30)
            self.assertEqual(st["clean_runs"], 1)
            self.assertEqual(st["items_cleaned"], 1)
            self.assertEqual(st["exclusive_bytes_freed"], six_gib)
            self.assertTrue(any("sccache" in tip for tip in st["suggestions"]))

    def test_cli_init_audit_clean_stats_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _, repo = self._make_repo(tmp)
            cfg_path = tmp / "config.toml"
            state_dir = tmp / "state"
            cfg_path.write_text(
                f'roots = ["{tmp / "work"}"]\nidle_hours = 24.0\nlive_link_dirs = []\n'
                f'prune_docker = false\nprune_agent_sessions = false\nstate_dir = "{state_dir}"\n'
                f'tmp_root = "{tmp / "faketmp"}"\n',
                encoding="utf-8",
            )
            stale_tmp = tmp / "faketmp" / "tmpab12cd34"
            stale_tmp.mkdir(parents=True)
            os.utime(stale_tmp, (time.time() - 48 * 3600,) * 2)
            orphan = repo / ".worktrees" / "cli-orphan"
            orphan.mkdir(parents=True)
            old_ts = time.time() - 30 * 3600
            os.utime(orphan, (old_ts, old_ts))

            def _run(*argv: str) -> dict:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli.main(["--config", str(cfg_path), "--json", *argv])
                self.assertEqual(rc, 0, f"cli {argv} failed: {buf.getvalue()}")
                return json.loads(buf.getvalue())

            audit_out = _run("audit")
            self.assertEqual(audit_out["candidates"], 1)
            dry_out = _run("clean", "--dry-run")
            self.assertEqual(dry_out["cleaned"], 1)
            self.assertEqual(dry_out["tmp"]["removed"], 1)
            self.assertEqual(dry_out["free_space_changes"], [])
            self.assertTrue(orphan.exists())
            self.assertTrue(stale_tmp.exists())

            clean_out = _run("clean")
            self.assertEqual(clean_out["cleaned"], 1)
            for row in clean_out["free_space_changes"]:
                self.assertEqual(row["change_bytes"], row["after_bytes"] - row["before_bytes"])
            self.assertTrue(clean_out["free_space_changes"])
            self.assertEqual(clean_out["by_kind"].get("tmp_stale"), 1)
            self.assertFalse(orphan.exists())
            self.assertFalse(stale_tmp.exists())

            stats_out = _run("stats")
            self.assertEqual(stats_out["items_cleaned"], 2)
            self.assertEqual(stats_out["free_space_receipts"][0]["filesystems"], clean_out["free_space_changes"])

    def test_stat_cache_hits_on_second_scan_and_handles_unborn_repo_and_pressure_floor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _, repo = self._make_repo(tmp)
            unborn = tmp / "work" / "empty-repo"
            subprocess.run(["git", "init", "-b", "main", str(unborn)], check=True, capture_output=True)

            orphan = repo / ".worktrees" / "cached-orphan"
            orphan.mkdir(parents=True)
            old_ts = time.time() - 30 * 3600
            os.utime(orphan, (old_ts, old_ts))

            cfg = SweepConfig(
                roots=(tmp / "work",),
                worktree=WorktreePolicy(idle_hours=24.0),
                live_link_dirs=(),
                state_dir=tmp / "state",
            )
            engine, ports = _make_engine()
            guard = SafetyEvaluator(
                allowed_roots=cfg.roots,
                fs=ports.fs,
                proc=ports.proc,
                in_use_override=lambda _: False,
            )
            with SqliteSweepLedger(cfg.state_dir / "ledger.db") as ledger:
                s1 = engine.scan(cfg, guard, home=tmp, measure_bytes=True, cache=ledger)
                self.assertEqual(s1.errors, ())
                self.assertEqual(s1.kept.cache_hits, 0)
                self.assertEqual(len(s1.candidates), 1)

                s2 = engine.scan(cfg, guard, home=tmp, measure_bytes=True, cache=ledger)
                self.assertEqual(s2.errors, ())
                self.assertGreaterEqual(s2.kept.cache_hits, 1)
                self.assertEqual(len(s2.candidates), 1)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["clean", "--if-free-below-gib", "0.001", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["skipped"])

    def test_dangling_gitfile_is_ignored_during_repo_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            work = tmp / "work"
            dangling = work / "synced-copy" / ".claude" / "worktrees" / "orphan-wt"
            dangling.mkdir(parents=True)
            (dangling / ".git").write_text(f"gitdir: {work / 'synced-copy/.git/worktrees/orphan-wt'}\n", encoding="utf-8")

            cfg = SweepConfig(
                roots=(work,),
                worktree=WorktreePolicy(idle_hours=24.0),
                live_link_dirs=(),
                state_dir=tmp / "state",
            )
            engine, ports = _make_engine()
            guard = SafetyEvaluator(allowed_roots=cfg.roots, fs=ports.fs, proc=ports.proc)
            with SqliteSweepLedger(cfg.state_dir / "ledger.db") as ledger:
                # Even if an older release cached the dangling gitfile in repo_discovery, validate on cache hit.
                ledger.put_cached_repos(work, ports.fs.stat(work).mtime_ns, [dangling])
                scan = engine.scan(cfg, guard, home=tmp, measure_bytes=False, cache=ledger)
            self.assertEqual(scan.errors, ())
            self.assertEqual(scan.kept.repos, 0)


if __name__ == "__main__":
    unittest.main()
