"""Real-boundary tests for fail-closed live-state workspace, job-artifact, and legacy-mod retention rules."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path

from file_sweep.adapters.clock import SystemClock
from file_sweep.adapters.docker import DockerCliAdapter
from file_sweep.adapters.filesystem import LocalFilesystem, LocalProcessInspector, LocalSizeMeasurer
from file_sweep.adapters.git import GitCliAdapter
from file_sweep.adapters.live_state import (
    CliSqliteLiveStateAdapter,
    parse_live_terminal_cwds_json,
    parse_workspace_spaces_json,
)
from file_sweep.adapters.microsandbox import MicrosandboxCliAdapter
from file_sweep.adapters.pins import FileAndHttpPinStore
from file_sweep.domain.config import LiveRetentionPolicy, SweepConfig, parse_config_dict
from file_sweep.domain.engine import CleanupEngine, EnginePorts
from file_sweep.domain.live_retention import DAY, HOUR, scan_live_retention
from file_sweep.domain.safety import SafetyEvaluator
from file_sweep.domain.types import (
    ActionOutcome,
    CandidateKind,
    LiveRetentionKeepReason,
    LiveRetentionRuleKind,
    LiveStateStatus,
)


class _FixedClock(SystemClock):
    def __init__(self, now_val: float) -> None:
        self._now = now_val

    def now(self) -> float:
        return self._now


def _write_script(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _set_mtime(path: Path, ts: float) -> None:
    os.utime(path, (ts, ts))


def _create_job_db(
    db_path: Path,
    *,
    jobs: list[tuple[str, str]] = (),
    sandbox_tasks: list[tuple[str, str]] = (),
) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("CREATE TABLE jobs (id TEXT PRIMARY KEY, state TEXT NOT NULL)")
        conn.execute("CREATE TABLE sandbox_tasks (id TEXT PRIMARY KEY, state TEXT NOT NULL)")
        conn.executemany("INSERT INTO jobs (id, state) VALUES (?, ?)", jobs)
        conn.executemany("INSERT INTO sandbox_tasks (id, state) VALUES (?, ?)", sandbox_tasks)
        conn.commit()
    finally:
        conn.close()


class LiveStateAdapterBoundaryTests(unittest.TestCase):
    def test_parse_helpers_accept_valid_and_reject_malformed(self) -> None:
        spaces = parse_workspace_spaces_json(json.dumps({"spaces": [{"id": "sp111"}, {"id": "sp222"}]}))
        self.assertEqual(spaces, frozenset({"sp111", "sp222"}))
        with self.assertRaises(ValueError):
            parse_workspace_spaces_json('{"spaces": "not-a-list"}')
        with self.assertRaises(ValueError):
            parse_workspace_spaces_json("{invalid")

        cwds = parse_live_terminal_cwds_json(
            json.dumps(
                {
                    "terminals": [
                        {"state": "live", "cwd": "/tmp/a"},
                        {"state": "finished", "cwd": "/tmp/b"},
                    ]
                }
            )
        )
        self.assertEqual(cwds, frozenset({Path("/tmp/a").resolve(strict=False)}))
        with self.assertRaises(ValueError):
            parse_live_terminal_cwds_json('{"terminals": 123}')

    def test_cli_db_adapter_real_scripts_and_sqlite_fail_closed(self) -> None:
        adapter = CliSqliteLiveStateAdapter()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws_ok = _write_script(
                root / "ws-ok.sh",
                '#!/bin/sh\nprintf \'{"spaces":[{"id":"spaaaa1111"},{"id":"spbbbb2222"}]}\'\n',
            )
            term_ok = _write_script(
                root / "term-ok.sh",
                f'#!/bin/sh\nprintf \'{{"terminals":[{{"state":"live","cwd":"{root}"}}]}}\'\n',
            )
            ws_fail = _write_script(root / "ws-fail.sh", "#!/bin/sh\necho 'socket down' >&2\nexit 1\n")
            ws_bad_json = _write_script(root / "ws-bad.sh", "#!/bin/sh\nprintf 'not-json'\n")

            ws = adapter.live_workspace_state((str(ws_ok),), (str(term_ok),))
            self.assertIs(ws.status, LiveStateStatus.AVAILABLE)
            self.assertEqual(ws.live_space_ids, frozenset({"spaaaa1111", "spbbbb2222"}))
            self.assertIn(root.resolve(), ws.live_terminal_cwds)

            ws_err = adapter.live_workspace_state((str(ws_fail),), (str(term_ok),))
            self.assertIs(ws_err.status, LiveStateStatus.UNREACHABLE)
            self.assertIn("socket down", ws_err.error)

            ws_bad = adapter.live_workspace_state((str(ws_bad_json),), (str(term_ok),))
            self.assertIs(ws_bad.status, LiveStateStatus.UNREACHABLE)

            ws_missing = adapter.live_workspace_state((str(root / "nonexistent-bin"),))
            self.assertIs(ws_missing.status, LiveStateStatus.UNREACHABLE)

            db_path = root / "jobs.db"
            _create_job_db(
                db_path,
                jobs=[("job-running", "running"), ("job-queued", "queued"), ("job-done", "delivered")],
                sandbox_tasks=[("task-run", "running"), ("task-ok", "succeeded"), ("task-err", "failed")],
            )
            js_ok = adapter.live_job_state(db_path)
            self.assertIs(js_ok.status, LiveStateStatus.AVAILABLE)
            self.assertEqual(js_ok.active_job_ids, frozenset({"job-running", "job-queued", "task-run"}))

            js_missing = adapter.live_job_state(root / "missing.db")
            self.assertIs(js_missing.status, LiveStateStatus.UNREACHABLE)

            corrupt_db = root / "corrupt.db"
            corrupt_db.write_bytes(b"not a sqlite database")
            js_corrupt = adapter.live_job_state(corrupt_db)
            self.assertIs(js_corrupt.status, LiveStateStatus.UNREACHABLE)


class LiveRetentionDomainTests(unittest.TestCase):
    def _build_engine(self, now: float) -> tuple[CleanupEngine, EnginePorts]:
        ports = EnginePorts(
            clock=_FixedClock(now),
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

    def test_config_parser_defaults_and_allowed_roots(self) -> None:
        home = Path("/tmp/fake-home")
        cfg_off = parse_config_dict({}, home=home, cache_base=home / ".cache", default_state_dir=home / ".state")
        self.assertFalse(cfg_off.live_retention.enabled)
        self.assertEqual(cfg_off.live_retention.allowed_roots(), ())

        cfg_on = parse_config_dict(
            {
                "workspace_state_root": "~/.local/share/ws-lead",
                "workspace_state_grace_hours": 48.0,
                "workspace_live_cmd": ["ws-cli", "ls"],
                "job_artifacts_root": "~/.local/state/jobs/job-artifacts",
                "job_artifacts_days": 14.0,
                "job_state_db": "~/.local/state/jobs/jobs.db",
                "mods_root": "~/.config/app/mods",
                "layouts_root": "~/.config/app/layouts",
            },
            home=home,
            cache_base=home / ".cache",
            default_state_dir=home / ".state",
        )
        self.assertTrue(cfg_on.live_retention.enabled)
        self.assertEqual(cfg_on.live_retention.workspace_state_grace_hours, 48.0)
        self.assertEqual(cfg_on.live_retention.job_artifacts_days, 14.0)
        self.assertEqual(cfg_on.live_retention.workspace_live_cmd, ("ws-cli", "ls"))
        self.assertIn(home / ".local/share/ws-lead", cfg_on.all_allowed_roots(home=home))
        self.assertIn(home / ".local/state/jobs/job-artifacts", cfg_on.all_allowed_roots(home=home))
        self.assertIn(home / ".config/app/mods", cfg_on.all_allowed_roots(home=home))

    def test_end_to_end_scan_execute_and_toctou_protection(self) -> None:
        now = 1_750_000_000.0
        old_lead = now - 48 * HOUR
        fresh_lead = now - 2 * HOUR
        old_artifact = now - 10 * DAY
        fresh_artifact = now - 2 * DAY

        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            ws_root = base / "ws-lead"
            job_artifacts = base / "job-artifacts"
            job_db = base / "jobs.db"
            mods_root = base / "mods"
            layouts_root = base / "layouts"
            for d in (ws_root, job_artifacts, mods_root, layouts_root, layouts_root / ".state"):
                d.mkdir(parents=True, exist_ok=True)

            # 1. Workspace state entries: live, fresh dead, aged dead, TOCTOU target, and non-space files
            for sp_name, ts in (
                ("splive01", old_lead),
                ("spfresh02", fresh_lead),
                ("spdead03", old_lead),
                ("spto04", old_lead),
            ):
                d = ws_root / sp_name
                d.mkdir()
                (d / "note.md").write_text("hi", encoding="utf-8")
                _set_mtime(d / "note.md", ts)
                _set_mtime(d, ts)
                for ext in (".lock", ".lead", ".md", ".wake.json", ".wake.lock"):
                    f = ws_root / f"{sp_name}{ext}"
                    f.write_text("x", encoding="utf-8")
                    _set_mtime(f, ts)
            named_dir = ws_root / "workspace-main"
            named_dir.mkdir()
            _set_mtime(named_dir, old_lead)
            hist_file = ws_root / "spdead03-history.md"
            hist_file.write_text("keep", encoding="utf-8")
            _set_mtime(hist_file, old_lead)

            # 2. Job artifacts & real SQLite DB
            _create_job_db(
                job_db,
                jobs=[("job-active", "running"), ("job-old", "delivered"), ("job-fresh", "delivered")],
                sandbox_tasks=[("task-active", "running")],
            )
            for name, ts in (
                ("job-active", old_artifact),
                ("task-active", old_artifact),
                ("job-old", old_artifact),
                ("job-fresh", fresh_artifact),
            ):
                ad = job_artifacts / name
                ad.mkdir()
                (ad / "log.txt").write_text("log", encoding="utf-8")
                _set_mtime(ad / "log.txt", ts)
                _set_mtime(ad, ts)

            # 3. Legacy mods & layouts
            (layouts_root / "main.json").write_text(
                json.dumps({"id": "root", "content": {"mod": "art-used-01"}}),
                encoding="utf-8",
            )
            (layouts_root / ".state" / "active.json").write_text(
                json.dumps({"file": {"children": [{"content": {"mod": "toast-edited-kept"}}]}}),
                encoding="utf-8",
            )
            for mod_name in ("art-used-01", "art-stale-99", "toast-edited-kept", "toast-edited-old", "toast-muted", "agents"):
                md = mods_root / mod_name
                md.mkdir()
                (md / "index.js").write_text("// mod", encoding="utf-8")

            # Live state scripts (spto04 becomes live before execute to prove TOCTOU recheck)
            state_file = base / "live_spaces.json"
            state_file.write_text(json.dumps({"spaces": [{"id": "splive01"}]}), encoding="utf-8")
            ws_script = _write_script(base / "ws-ls.sh", f'#!/bin/sh\ncat "{state_file}"\n')
            term_script = _write_script(base / "term-ls.sh", "#!/bin/sh\nprintf '{\"terminals\":[]}'\n")

            engine, ports = self._build_engine(now)
            policy = LiveRetentionPolicy(
                workspace_state_root=ws_root,
                workspace_state_grace_hours=24.0,
                workspace_live_cmd=(str(ws_script),),
                workspace_terminals_cmd=(str(term_script),),
                job_artifacts_root=job_artifacts,
                job_artifacts_days=7.0,
                job_state_db=job_db,
                mods_root=mods_root,
                layouts_root=layouts_root,
            )
            cfg = SweepConfig(live_retention=policy)
            guard = SafetyEvaluator(allowed_roots=cfg.all_allowed_roots(home=base), fs=ports.fs, proc=ports.proc)

            scan = scan_live_retention(
                policy,
                state_port=ports.live_state,
                guard=guard,
                fs=ports.fs,
                proc=ports.proc,
                sizer=ports.sizer,
                now=now,
                measure_bytes=True,
            )
            self.assertEqual(scan.errors, [])
            cand_paths = {c.path for c in scan.candidates}
            cand_kinds = {c.kind for c in scan.candidates}
            self.assertEqual(
                cand_kinds,
                {
                    CandidateKind.WORKSPACE_STATE_ORPHAN,
                    CandidateKind.JOB_ARTIFACT_AGED,
                    CandidateKind.LEGACY_MOD_UNREFERENCED,
                },
            )
            self.assertIn(ws_root / "spdead03", cand_paths)
            self.assertIn(ws_root / "spdead03.wake.json", cand_paths)
            self.assertIn(ws_root / "spto04", cand_paths)
            self.assertIn(job_artifacts / "job-old", cand_paths)
            self.assertIn(mods_root / "art-stale-99", cand_paths)
            self.assertIn(mods_root / "toast-edited-old", cand_paths)

            self.assertNotIn(ws_root / "splive01", cand_paths)
            self.assertNotIn(ws_root / "spfresh02", cand_paths)
            self.assertNotIn(named_dir, cand_paths)
            self.assertNotIn(hist_file, cand_paths)
            self.assertNotIn(job_artifacts / "job-active", cand_paths)
            self.assertNotIn(job_artifacts / "task-active", cand_paths)
            self.assertNotIn(job_artifacts / "job-fresh", cand_paths)
            self.assertNotIn(mods_root / "art-used-01", cand_paths)
            self.assertNotIn(mods_root / "toast-edited-kept", cand_paths)
            self.assertNotIn(mods_root / "toast-muted", cand_paths)
            self.assertNotIn(mods_root / "agents", cand_paths)

            kept_reasons = {(k.path.name, k.reason) for k in scan.kept}
            self.assertIn(("splive01", LiveRetentionKeepReason.LIVE_WORKSPACE), kept_reasons)
            self.assertIn(("spfresh02", LiveRetentionKeepReason.WITHIN_GRACE_PERIOD), kept_reasons)
            self.assertIn(("job-active", LiveRetentionKeepReason.ACTIVE_JOB), kept_reasons)
            self.assertIn(("art-used-01", LiveRetentionKeepReason.REFERENCED_IN_LAYOUT), kept_reasons)

            # TOCTOU: spto04 becomes live after scan, before execute
            state_file.write_text(
                json.dumps({"spaces": [{"id": "splive01"}, {"id": "spto04"}]}),
                encoding="utf-8",
            )
            for cand in scan.candidates:
                rec = engine.execute(cand, guard, config=cfg, home=base, dry_run=False, measure_bytes=True)
                if cand.target_id == "spto04":
                    self.assertIs(rec.action, ActionOutcome.ERROR)
                else:
                    self.assertIs(rec.action, ActionOutcome.DELETED, f"failed on {cand.path}: {rec.reason}")

            self.assertTrue((ws_root / "spto04").exists())
            self.assertTrue((ws_root / "splive01").exists())
            self.assertFalse((ws_root / "spdead03").exists())
            self.assertFalse((job_artifacts / "job-old").exists())
            self.assertTrue((job_artifacts / "job-active").exists())
            self.assertFalse((mods_root / "art-stale-99").exists())
            self.assertFalse((mods_root / "toast-edited-old").exists())
            self.assertTrue((mods_root / "art-used-01").exists())

    def test_fail_closed_when_live_state_db_or_layouts_unreadable(self) -> None:
        now = 1_750_000_000.0
        old_ts = now - 10 * DAY
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            ws_root = base / "ws-lead"
            job_artifacts = base / "job-artifacts"
            mods_root = base / "mods"
            layouts_root = base / "layouts"
            for d in (ws_root, job_artifacts, mods_root, layouts_root):
                d.mkdir(parents=True, exist_ok=True)

            dead_sp = ws_root / "spdead99"
            dead_sp.mkdir()
            _set_mtime(dead_sp, old_ts)
            old_job = job_artifacts / "job-old"
            old_job.mkdir()
            _set_mtime(old_job, old_ts)
            old_mod = mods_root / "art-stale-01"
            old_mod.mkdir()
            (layouts_root / "broken.json").write_text("{corrupt", encoding="utf-8")

            ws_down = _write_script(base / "ws-down.sh", "#!/bin/sh\nexit 1\n")
            _, ports = self._build_engine(now)
            policy = LiveRetentionPolicy(
                workspace_state_root=ws_root,
                workspace_live_cmd=(str(ws_down),),
                job_artifacts_root=job_artifacts,
                job_state_db=base / "missing-jobs.db",
                mods_root=mods_root,
                layouts_root=layouts_root,
            )
            guard = SafetyEvaluator(allowed_roots=policy.allowed_roots(), fs=ports.fs, proc=ports.proc)
            scan = scan_live_retention(
                policy,
                state_port=ports.live_state,
                guard=guard,
                fs=ports.fs,
                proc=ports.proc,
                sizer=None,
                now=now,
            )
            self.assertEqual(scan.candidates, [])
            self.assertEqual(len(scan.errors), 3)
            self.assertTrue(any("Live workspace state unreachable" in e for e in scan.errors))
            self.assertTrue(any("Job state DB unreachable" in e for e in scan.errors))
            self.assertTrue(any("Layout JSON unreadable" in e for e in scan.errors))

            single = scan_live_retention(
                policy,
                state_port=ports.live_state,
                guard=guard,
                fs=ports.fs,
                proc=ports.proc,
                sizer=None,
                now=now,
                rule_filter=LiveRetentionRuleKind.ORPHANED_WORKSPACE_STATE,
            )
            self.assertEqual(single.candidates, [])
            self.assertEqual(len(single.errors), 1)


class JobCacheRetentionTests(unittest.TestCase):
    """Fleet job caches (`~/.cache/fleet-git/<slug>`): idle slugs and leaked run worktrees, never live or fresh ones."""

    def _age_dirs(self, top: Path, ts: float) -> None:
        for cur, dirs, _files in os.walk(top):
            for d in dirs:
                _set_mtime(Path(cur) / d, ts)
        _set_mtime(top, ts)

    def _populate(self, d: Path, ts: float) -> None:
        d.mkdir(parents=True, exist_ok=True)
        (d / "blob").write_bytes(b"x" * 4096)
        _set_mtime(d / "blob", ts)
        _set_mtime(d, ts)

    def test_idle_fleet_git_slugs_and_leaked_runs_are_candidates_live_ones_kept(self) -> None:
        import subprocess
        import time

        now = time.time()
        old = now - 5 * DAY
        fresh = now - 2 * HOUR
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            cache = base / ".cache" / "fleet-git"

            idle = cache / "idle-repo"
            for sub in ("mirror.git/objects", "cargo-target/debug", "runs/wt.AAAAAA", "runs"):
                self._populate(idle / sub, old)
            self._age_dirs(idle, old)

            active = cache / "active-repo"
            self._populate(active / "mirror.git/objects", old)
            self._populate(active / "cargo-target/debug", fresh)
            self._populate(active / "runs/wt.LEAKED", old)
            self._populate(active / "runs/wt.FRESH", fresh)
            _set_mtime(active / "runs", fresh)
            _set_mtime(active, old)

            busy = cache / "busy-repo"
            for sub in ("mirror.git/objects", "runs"):
                self._populate(busy / sub, old)
            self._age_dirs(busy, old)

            # Not a directory or a symlink at slug level: ignore.
            (cache / "stray.lock").write_text("", encoding="utf-8")
            _set_mtime(cache / "stray.lock", old)
            (cache / "link-repo").symlink_to(idle)

            cfg = parse_config_dict(
                {"job_cache_roots": ["~/.cache/fleet-git"], "job_cache_idle_hours": 48.0},
                home=base,
                cache_base=base / ".cache",
                default_state_dir=base / ".state",
            )
            self.assertTrue(cfg.live_retention.enabled)
            self.assertIn(cache, cfg.all_allowed_roots(home=base))

            ports = EnginePorts(
                clock=_FixedClock(now),
                fs=LocalFilesystem(),
                proc=LocalProcessInspector(),
                sizer=LocalSizeMeasurer(),
                git=GitCliAdapter(),
                docker=DockerCliAdapter(),
                snapshots=MicrosandboxCliAdapter(),
                pins=FileAndHttpPinStore(),
                live_state=CliSqliteLiveStateAdapter(),
            )
            engine = CleanupEngine(ports)
            holder = subprocess.Popen(["sleep", "120"], cwd=busy / "runs")
            try:
                guard = SafetyEvaluator(allowed_roots=cfg.all_allowed_roots(home=base), fs=ports.fs, proc=ports.proc)
                scan = scan_live_retention(
                    cfg.live_retention,
                    state_port=ports.live_state,
                    guard=guard,
                    fs=ports.fs,
                    proc=ports.proc,
                    sizer=ports.sizer,
                    now=now,
                    measure_bytes=True,
                )
                self.assertEqual(scan.errors, [])
                cand_paths = {c.path for c in scan.candidates}
                self.assertEqual(cand_paths, {idle, active / "runs/wt.LEAKED"})
                self.assertEqual({c.kind for c in scan.candidates}, {CandidateKind.JOB_CACHE_IDLE})
                self.assertTrue(
                    all(c.bytes_measure is not None and c.bytes_measure.apparent_bytes > 0 for c in scan.candidates)
                )

                kept = {(k.path, k.reason) for k in scan.kept}
                self.assertIn((active, LiveRetentionKeepReason.WITHIN_GRACE_PERIOD), kept)
                self.assertIn((active / "runs/wt.FRESH", LiveRetentionKeepReason.WITHIN_GRACE_PERIOD), kept)
                self.assertIn((busy, LiveRetentionKeepReason.UNSAFE_PATH), kept)

                # TOCTOU: a job writes into the leaked worktree after the audit; execute must refuse it.
                (active / "runs/wt.LEAKED/new-output").write_text("job", encoding="utf-8")
                for cand in scan.candidates:
                    rec = engine.execute(cand, guard, config=cfg, home=base, dry_run=False, measure_bytes=False)
                    if cand.path == active / "runs/wt.LEAKED":
                        self.assertIs(rec.action, ActionOutcome.ERROR)
                    else:
                        self.assertIs(rec.action, ActionOutcome.DELETED, rec.reason)
            finally:
                holder.kill()
                holder.wait()

            self.assertFalse(idle.exists())
            self.assertTrue((active / "runs/wt.LEAKED").exists())
            self.assertTrue((active / "runs/wt.FRESH").exists())
            self.assertTrue((active / "mirror.git/objects/blob").exists())
            self.assertTrue((busy / "mirror.git/objects/blob").exists())
            self.assertTrue(idle.parent.joinpath("link-repo").is_symlink())

    def test_job_cache_roots_absent_means_rule_off(self) -> None:
        home = Path("/tmp/fake-home")
        cfg = parse_config_dict({}, home=home, cache_base=home / ".cache", default_state_dir=home / ".state")
        self.assertEqual(cfg.live_retention.job_cache_roots, ())
        self.assertFalse(cfg.live_retention.enabled)


class CacheScratchRetentionTests(unittest.TestCase):
    """Ad hoc `~/.cache/<name>` scratch folders: remove idle ones; keep fresh, listed, hidden, busy, and job-cache roots."""

    def _tree(self, top: Path, ts: float) -> None:
        (top / "sub").mkdir(parents=True, exist_ok=True)
        (top / "sub" / "blob").write_bytes(b"x" * 4096)
        for p in (top / "sub" / "blob", top / "sub", top):
            _set_mtime(p, ts)

    def test_idle_scratch_dirs_are_candidates_and_protected_ones_stay(self) -> None:
        import subprocess
        import time

        now = time.time()
        old = now - 12 * DAY
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            cache = base / ".cache"
            stale = cache / "twin-target"
            stale_venv = cache / "is17-venv"
            fresh = cache / "lx-video"
            listed = cache / "huggingface"
            hidden = cache / ".bun"
            job_root = cache / "fleet-git"
            busy = cache / "busy-scratch"
            for d in (stale, stale_venv, fresh, listed, hidden, job_root, busy):
                self._tree(d, old)
            # One file written 3 days ago keeps the whole folder.
            (fresh / "sub" / "new").write_text("recent", encoding="utf-8")
            _set_mtime(fresh / "sub" / "new", now - 3 * DAY)
            _set_mtime(fresh / "sub", old)
            (cache / "loose.log").write_text("log", encoding="utf-8")
            _set_mtime(cache / "loose.log", old)
            (cache / "link").symlink_to(stale)

            cfg = parse_config_dict(
                {
                    "cache_scratch_roots": ["~/.cache"],
                    "cache_scratch_days": 10,
                    "cache_scratch_keep": ["hugging*"],
                    "job_cache_roots": ["~/.cache/fleet-git"],
                },
                home=base,
                cache_base=cache,
                default_state_dir=base / ".state",
            )
            self.assertTrue(cfg.live_retention.enabled)
            self.assertIn(cache, cfg.all_allowed_roots(home=base))

            ports = EnginePorts(
                clock=_FixedClock(now),
                fs=LocalFilesystem(),
                proc=LocalProcessInspector(),
                sizer=LocalSizeMeasurer(),
                git=GitCliAdapter(),
                docker=DockerCliAdapter(),
                snapshots=MicrosandboxCliAdapter(),
                pins=FileAndHttpPinStore(),
                live_state=CliSqliteLiveStateAdapter(),
            )
            engine = CleanupEngine(ports)
            holder = subprocess.Popen(["sleep", "120"], cwd=busy / "sub")
            try:
                guard = SafetyEvaluator(allowed_roots=cfg.all_allowed_roots(home=base), fs=ports.fs, proc=ports.proc)
                scan = scan_live_retention(
                    cfg.live_retention,
                    state_port=ports.live_state,
                    guard=guard,
                    fs=ports.fs,
                    proc=ports.proc,
                    sizer=ports.sizer,
                    now=now,
                    measure_bytes=True,
                    rule_filter=LiveRetentionRuleKind.IDLE_CACHE_SCRATCH,
                )
                self.assertEqual(scan.errors, [])
                self.assertEqual({c.path for c in scan.candidates}, {stale, stale_venv})
                self.assertEqual({c.kind for c in scan.candidates}, {CandidateKind.CACHE_SCRATCH_IDLE})
                self.assertTrue(all(c.bytes_measure.apparent_bytes > 0 for c in scan.candidates))
                kept = {(k.path, k.reason) for k in scan.kept}
                self.assertIn((fresh, LiveRetentionKeepReason.WITHIN_GRACE_PERIOD), kept)
                self.assertIn((busy, LiveRetentionKeepReason.UNSAFE_PATH), kept)

                # TOCTOU: a write after the audit must block deletion of that folder only.
                (stale_venv / "sub" / "late").write_text("job", encoding="utf-8")
                for cand in scan.candidates:
                    rec = engine.execute(cand, guard, config=cfg, home=base, dry_run=False, measure_bytes=False)
                    expected = ActionOutcome.ERROR if cand.path == stale_venv else ActionOutcome.DELETED
                    self.assertIs(rec.action, expected, rec.reason)
            finally:
                holder.kill()
                holder.wait()

            self.assertFalse(stale.exists())
            for d in (stale_venv, fresh, listed, hidden, job_root, busy):
                self.assertTrue((d / "sub" / "blob").exists(), d)
            self.assertTrue((cache / "loose.log").exists())
            self.assertTrue((cache / "link").is_symlink())

    def test_scratch_roots_must_be_inside_the_cache_and_days_have_a_floor(self) -> None:
        home = Path("/tmp/fake-home")
        kwargs = {"home": home, "cache_base": home / ".cache", "default_state_dir": home / ".state"}
        with self.assertRaises(ValueError):
            parse_config_dict({"cache_scratch_roots": ["~/Work"]}, **kwargs)
        cfg = parse_config_dict({"cache_scratch_roots": ["~/.cache"], "cache_scratch_days": 1}, **kwargs)
        self.assertEqual(cfg.live_retention.cache_scratch_days, 7.0)
        self.assertEqual(parse_config_dict({}, **kwargs).live_retention.cache_scratch_roots, ())


if __name__ == "__main__":
    unittest.main()
