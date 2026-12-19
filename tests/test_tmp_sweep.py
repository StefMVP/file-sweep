"""Tests for stale /tmp sweep against a disposable temp root with real processes, sockets, and symlinks."""

from __future__ import annotations

import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from file_sweep import cli
from file_sweep.adapters.clock import SystemClock
from file_sweep.adapters.filesystem import LocalFilesystem, LocalProcessInspector, read_mounts
from file_sweep.domain.config import TmpPressurePolicy, parse_config_dict
from file_sweep.domain.tmp_sweep import classify_pressure, name_pattern, sweep_tmp_entries
from file_sweep.domain.types import ActionOutcome, FilesystemUsage, TmpKeepReason, TmpPressureDriver, TmpPressureLevel

OLD = time.time() - 48 * 3600
UID = os.getuid()


def _age(path: Path, ts: float = OLD) -> None:
    if path.is_dir() and not path.is_symlink():
        for dirpath, dirnames, filenames in os.walk(path, topdown=False):
            for name in dirnames + filenames:
                os.utime(os.path.join(dirpath, name), (ts, ts), follow_symlinks=False)
    os.utime(path, (ts, ts), follow_symlinks=False)


def _hold_open(path: Path) -> subprocess.Popen:
    proc = subprocess.Popen(
        [sys.executable, "-c", "import sys,time; f=open(sys.argv[1]); print('ok', flush=True); time.sleep(60)", str(path)],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None and proc.stdout.readline().strip() == "ok"
    return proc


def _sleep_in(cwd: Path) -> subprocess.Popen:
    return subprocess.Popen(["sleep", "60"], cwd=cwd)


class TmpSweepTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="fsw-")
        self.base = Path(self._td.name)
        self.root = self.base / "root"
        self.outside = self.base / "outside"
        self.root.mkdir()
        self.outside.mkdir()
        self.procs: list[subprocess.Popen] = []
        self.socks: list[socket.socket] = []
        self.fs = LocalFilesystem()
        self.proc = LocalProcessInspector()
        self.clock = SystemClock()

    def tearDown(self) -> None:
        for proc in self.procs:
            proc.kill()
            proc.wait()
            if proc.stdout is not None:
                proc.stdout.close()
        for sock in self.socks:
            sock.close()
        self._td.cleanup()

    def _build(self) -> dict[str, Path]:
        r = self.root
        entries: dict[str, Path] = {}
        entries["old_dir"] = r / "tmpab12cd34"
        (entries["old_dir"] / "sim").mkdir(parents=True)
        (entries["old_dir"] / "worker.py").write_text("x" * 5000, encoding="utf-8")
        entries["old_file"] = r / "eval_archive_44.tar.zst"
        entries["old_file"].write_bytes(b"z" * 8192)
        entries["old_ro"] = r / "gomod-ro"
        (entries["old_ro"] / "pkg").mkdir(parents=True)
        (entries["old_ro"] / "pkg" / "f.go").write_text("package x", encoding="utf-8")
        entries["new_file"] = r / "fresh.txt"
        entries["new_file"].write_text("new", encoding="utf-8")
        entries["new_inside"] = r / "job-1"
        (entries["new_inside"] / "sub").mkdir(parents=True)
        (entries["new_inside"] / "sub" / "now.txt").write_text("now", encoding="utf-8")
        entries["open_dir"] = r / "tmpopen0001"
        (entries["open_dir"] / "a" / "b").mkdir(parents=True)
        (entries["open_dir"] / "a" / "b" / "held.txt").write_text("held", encoding="utf-8")
        entries["cwd_dir"] = r / "work-gw"
        (entries["cwd_dir"] / "inner").mkdir(parents=True)
        entries["mount"] = r / ".aux_mnt1"
        entries["mount"].mkdir()
        entries["live_sock_dir"] = r / "daemon-x"
        entries["live_sock_dir"].mkdir()
        entries["sock"] = r / "agent.sock"
        target = self.outside / "precious.txt"
        target.write_text("keep me", encoding="utf-8")
        entries["target"] = target
        entries["link"] = r / "link-out"
        entries["link"].symlink_to(target)
        entries["link_dir"] = r / "tmplinkdir1"
        entries["link_dir"].mkdir()
        (entries["link_dir"] / "to-outside").symlink_to(self.outside)
        entries["protected"] = r / "protected"
        for name in (
            ".X11-unix",
            ".ICE-unix",
            ".X0-lock",
            f"claude-{UID}",
            f"codex-daemon-{UID}",
            "systemd-private-abc",
            "ssh-XXXXabc",
            f"tmux-{UID}",
        ):
            (r / name).mkdir()
        for name in os.listdir(r):
            _age(r / name)
        (entries["old_ro"] / "pkg").chmod(0o555)
        os.utime(entries["new_file"], None)
        os.utime(entries["new_inside"] / "sub" / "now.txt", None)
        s1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s1.bind(str(entries["live_sock_dir"] / "s"))
        s1.listen(1)
        s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s2.bind(str(entries["sock"]))
        self.socks += [s1, s2]
        _age(entries["live_sock_dir"])
        _age(entries["sock"])
        self.procs.append(_hold_open(entries["open_dir"] / "a" / "b" / "held.txt"))
        self.procs.append(_sleep_in(entries["cwd_dir"] / "inner"))
        return entries

    def _assert_swept(self, entries: dict[str, Path]) -> None:
        for gone in ("old_dir", "old_file", "old_ro", "link", "link_dir"):
            self.assertFalse(os.path.lexists(entries[gone]), gone)
        for kept in ("new_file", "new_inside", "open_dir", "cwd_dir", "mount", "live_sock_dir", "sock"):
            self.assertTrue(os.path.lexists(entries[kept]), kept)
        self.assertEqual(entries["target"].read_text(encoding="utf-8"), "keep me")
        self.assertTrue(self.outside.is_dir())
        for name in (
            ".X11-unix",
            ".ICE-unix",
            ".X0-lock",
            f"claude-{UID}",
            f"codex-daemon-{UID}",
            "systemd-private-abc",
            "ssh-XXXXabc",
            f"tmux-{UID}",
        ):
            self.assertTrue((self.root / name).exists(), name)

    def test_dry_run_reports_and_deletes_nothing_then_clean_removes_only_stale(self) -> None:
        entries = self._build()
        mounts = (entries["mount"],)
        before = sorted(os.listdir(self.root))
        dry = sweep_tmp_entries(
            self.root,
            fs=self.fs,
            proc=self.proc,
            clock=self.clock,
            age_hours=24,
            dry_run=True,
            mounts_override=mounts,
        )
        self.assertEqual(sorted(os.listdir(self.root)), before)
        self.assertEqual(
            {x.name for x in dry.removed},
            {"tmpab12cd34", "eval_archive_44.tar.zst", "gomod-ro", "link-out", "tmplinkdir1"},
        )
        kept = {x.name: x.reason for x in dry.entries if x.action is ActionOutcome.KEPT}
        self.assertEqual(kept["fresh.txt"], "recent")
        self.assertEqual(kept["job-1"], "recent")
        self.assertEqual(kept["tmpopen0001"], "in use")
        self.assertEqual(kept["work-gw"], "in use")
        self.assertEqual(kept["daemon-x"], "in use")
        self.assertEqual(kept[".aux_mnt1"], "mount point")
        self.assertEqual(kept["agent.sock"], "socket")
        self.assertEqual(kept[f"claude-{UID}"], "protected name")
        groups = {g["pattern"]: g for g in dry.groups()}
        self.assertIn("tmp* {sim,worker.py}", groups)
        self.assertGreaterEqual(int(groups["tmp* {sim,worker.py}"]["bytes"]), 5000)
        self.assertGreaterEqual(float(groups["tmp* {sim,worker.py}"]["min_age_hours"]), 47)

        real = sweep_tmp_entries(
            self.root,
            fs=self.fs,
            proc=self.proc,
            clock=self.clock,
            age_hours=24,
            dry_run=False,
            mounts_override=mounts,
        )
        self.assertEqual(real.errors, [])
        self._assert_swept(entries)

    def test_age_and_extra_protected_names_are_configurable(self) -> None:
        f = self.root / "tmpq1w2e3r4"
        f.write_text("x", encoding="utf-8")
        _age(f, time.time() - 3 * 3600)
        self.assertEqual(
            len(
                sweep_tmp_entries(
                    self.root, fs=self.fs, proc=self.proc, clock=self.clock, age_hours=24, dry_run=True, mounts_override=()
                ).removed
            ),
            0,
        )
        self.assertEqual(
            len(
                sweep_tmp_entries(
                    self.root, fs=self.fs, proc=self.proc, clock=self.clock, age_hours=2, dry_run=True, mounts_override=()
                ).removed
            ),
            1,
        )
        self.assertEqual(
            len(
                sweep_tmp_entries(
                    self.root,
                    fs=self.fs,
                    proc=self.proc,
                    clock=self.clock,
                    age_hours=2,
                    dry_run=True,
                    extra_protected_names=("tmpq*",),
                    mounts_override=(),
                ).removed
            ),
            0,
        )

    def test_other_owner_is_never_touched(self) -> None:
        f = self.root / "tmpz9y8x7w6"
        f.write_text("x", encoding="utf-8")
        _age(f)
        res = sweep_tmp_entries(
            self.root,
            fs=self.fs,
            proc=self.proc,
            clock=self.clock,
            age_hours=24,
            dry_run=False,
            uid=UID + 1,
            mounts_override=(),
        )
        self.assertTrue(f.exists())
        self.assertEqual(res.entries[0].reason, "other owner")

    def test_busy_entries_and_mounts_read_real_proc(self) -> None:
        d = self.root / "busy1"
        d.mkdir()
        (d / "f").write_text("x", encoding="utf-8")
        self.procs.append(_hold_open(d / "f"))
        self.assertIn("busy1", self.proc.busy_entry_names(self.root))
        self.assertIn(Path("/"), read_mounts())
        mounts_file = self.base / "mounts"
        mounts_file.write_text("tmpfs /tmp/a\\040b tmpfs rw 0 0\n", encoding="utf-8")
        self.assertEqual(read_mounts(mounts_file), (Path("/tmp/a b"),))

    def test_name_patterns_group_leaks(self) -> None:
        self.assertEqual(name_pattern("tmpk3j_x9a1", ("state", "sim", "worker.py")), "tmp* {state,sim,worker.py}")
        self.assertEqual(name_pattern(".tmp008HMD"), ".tmp*")
        self.assertEqual(name_pattern("tmp.uSF2N4FyIy", ("build",)), "tmp.* {build}")
        self.assertEqual(name_pattern("9f3a1c2e4b5d6e7f8a9b0c1d2e3f4a5b"), "*")
        self.assertEqual(name_pattern("svc-health-42"), "svc-health-N")
        self.assertEqual(name_pattern("bunx-1000-a1b2c3d4"), "bunx-N-*")
        self.assertEqual(name_pattern("node-compile-cache"), "node-compile-cache")

    def test_tmpfs_inode_pressure_prioritizes_inode_hogs_and_stops_at_target(self) -> None:
        six_hours_ago = time.time() - 6 * 3600
        one_hour_ago = time.time() - 1 * 3600

        inode_hog = self.root / "inode-hog"
        inode_hog.mkdir()
        for idx in range(25):
            (inode_hog / f"f{idx}").write_text("x", encoding="utf-8")
        _age(inode_hog, six_hours_ago)

        small_old = self.root / "small-old.txt"
        small_old.write_text("small", encoding="utf-8")
        _age(small_old, six_hours_ago)

        young = self.root / "young-dir"
        young.mkdir()
        (young / "a").write_text("y", encoding="utf-8")
        _age(young, one_hour_ago)

        busy_hog = self.root / "busy-hog"
        busy_hog.mkdir()
        for idx in range(20):
            (busy_hog / f"b{idx}").write_text("z", encoding="utf-8")
        _age(busy_hog, six_hours_ago)
        self.procs.append(_hold_open(busy_hog / "b0"))

        policy = TmpPressurePolicy(
            warn_pct=60.0,
            critical_pct=80.0,
            target_pct=50.0,
            elevated_age_hours=4.0,
            critical_age_hours=0.5,
        )
        # 70% inodes used (70/100) -> ELEVATED, driven by INODES. Removing inode_hog (26 inodes) drops to 44% (<50%).
        usage = FilesystemUsage(
            total_bytes=10_000_000,
            avail_bytes=9_000_000,
            total_inodes=100,
            avail_inodes=30,
            fstype="tmpfs",
        )
        res = sweep_tmp_entries(
            self.root,
            fs=self.fs,
            proc=self.proc,
            clock=self.clock,
            age_hours=24,
            dry_run=False,
            pressure_policy=policy,
            usage_override=usage,
            mounts_override=(),
        )
        self.assertEqual([e.name for e in res.removed], ["inode-hog"])
        self.assertEqual(res.inodes_removed, 26)
        self.assertFalse(inode_hog.exists())
        self.assertTrue(small_old.exists())
        self.assertTrue(young.exists())
        self.assertTrue(busy_hog.exists())
        assert res.pressure_before is not None and res.pressure_after is not None
        self.assertEqual(res.pressure_before.level, TmpPressureLevel.ELEVATED)
        self.assertEqual(res.pressure_before.driver, TmpPressureDriver.INODES)
        self.assertEqual(res.pressure_after.level, TmpPressureLevel.NORMAL)
        kept = {e.name: e.keep_reason for e in res.entries if e.action is ActionOutcome.KEPT}
        self.assertEqual(kept["small-old.txt"], TmpKeepReason.PRESSURE_TARGET_MET)
        self.assertEqual(kept["young-dir"], TmpKeepReason.RECENT)
        self.assertEqual(kept["busy-hog"], TmpKeepReason.IN_USE)

    def test_critical_pressure_prefers_older_tier_and_deescalates_before_young_entries(self) -> None:
        six_hours_ago = time.time() - 6 * 3600
        one_hour_ago = time.time() - 1 * 3600

        older_tier = self.root / "older-6h"
        older_tier.mkdir()
        for idx in range(19):
            (older_tier / f"o{idx}").write_text("x", encoding="utf-8")
        _age(older_tier, six_hours_ago)

        younger_tier = self.root / "younger-1h"
        younger_tier.mkdir()
        for idx in range(29):
            (younger_tier / f"y{idx}").write_text("y", encoding="utf-8")
        _age(younger_tier, one_hour_ago)

        policy = TmpPressurePolicy(
            warn_pct=60.0,
            critical_pct=80.0,
            target_pct=50.0,
            elevated_age_hours=4.0,
            critical_age_hours=0.5,
        )
        # 85% inodes -> CRITICAL. Deleting older_tier (20 inodes) drops to 65% (ELEVATED, cutoff 4h), sparing younger-1h!
        usage = FilesystemUsage(
            total_bytes=10_000_000,
            avail_bytes=9_000_000,
            total_inodes=100,
            avail_inodes=15,
            fstype="tmpfs",
        )
        res = sweep_tmp_entries(
            self.root,
            fs=self.fs,
            proc=self.proc,
            clock=self.clock,
            age_hours=24,
            dry_run=False,
            pressure_policy=policy,
            usage_override=usage,
            mounts_override=(),
        )
        self.assertEqual([e.name for e in res.removed], ["older-6h"])
        self.assertFalse(older_tier.exists())
        self.assertTrue(younger_tier.exists())
        kept = {e.name: e.keep_reason for e in res.entries if e.action is ActionOutcome.KEPT}
        self.assertEqual(kept["younger-1h"], TmpKeepReason.RECENT)

    def test_inner_prune_reclaims_stale_children_while_keeping_fresh_and_open_files(self) -> None:
        lock_dir = self.root / "NuGetScratchzed" / "lock"
        lock_dir.mkdir(parents=True)
        stale_lock = lock_dir / "a0b1c2d3e4f5061728394a5b6c7d8e9f"
        open_lock = lock_dir / "102132435465768798a9bacbdcedfe0f"
        fresh_lock = lock_dir / "ff00ee11dd22cc33bb44aa5599668877"
        for p in (stale_lock, open_lock, fresh_lock):
            p.write_text("", encoding="utf-8")
        _age(stale_lock, OLD)
        _age(open_lock, OLD)
        os.utime(fresh_lock, None)
        self.procs.append(_hold_open(open_lock))

        res = sweep_tmp_entries(
            self.root,
            fs=self.fs,
            proc=self.proc,
            clock=self.clock,
            age_hours=24,
            dry_run=False,
            inner_prune_globs=("NuGetScratch*/lock",),
            mounts_override=(),
        )
        self.assertTrue(lock_dir.is_dir())
        self.assertFalse(stale_lock.exists())
        self.assertTrue(open_lock.exists())
        self.assertTrue(fresh_lock.exists())
        self.assertEqual([e.name for e in res.removed], ["NuGetScratchzed/lock/a0b1c2d3e4f5061728394a5b6c7d8e9f"])
        self.assertEqual(res.groups()[0]["pattern"], "NuGetScratchzed/lock/*")
        kept = {e.name: e.keep_reason for e in res.entries if e.action is ActionOutcome.KEPT}
        self.assertEqual(kept["NuGetScratchzed/lock/102132435465768798a9bacbdcedfe0f"], TmpKeepReason.IN_USE)
        self.assertEqual(kept["NuGetScratchzed/lock/ff00ee11dd22cc33bb44aa5599668877"], TmpKeepReason.RECENT)

    def test_config_and_local_fs_usage_validate_tmp_pressure_policy(self) -> None:
        usage = self.fs.fs_usage(self.root)
        assert usage is not None
        self.assertGreater(usage.total_bytes, 0)
        self.assertGreater(usage.total_inodes, 0)
        self.assertTrue(bool(usage.fstype))
        snap = classify_pressure(usage, TmpPressurePolicy())
        self.assertIn(snap.level, (TmpPressureLevel.NORMAL, TmpPressureLevel.ELEVATED, TmpPressureLevel.CRITICAL))

        cfg = parse_config_dict(
            {
                "tmp_warn_pct": 65,
                "tmp_critical_pct": 85,
                "tmp_target_pct": 45,
                "tmp_elevated_age_hours": 3,
                "tmp_critical_age_hours": 0.25,
                "tmp_inner_prune_globs": ["NuGetScratch*/lock", "pytest-of-*"],
            },
            home=self.base,
            cache_base=self.base / ".cache",
            default_state_dir=self.base / ".state",
        )
        self.assertEqual(cfg.tmp.pressure.warn_pct, 65.0)
        self.assertEqual(cfg.tmp.pressure.critical_pct, 85.0)
        self.assertEqual(cfg.tmp.pressure.target_pct, 45.0)
        self.assertEqual(cfg.tmp.inner_prune_globs, ("NuGetScratch*/lock", "pytest-of-*"))

        for bad in (
            {"tmp_warn_pct": 60, "tmp_target_pct": 70},
            {"tmp_warn_pct": 80, "tmp_critical_pct": 70},
            {"tmp_elevated_age_hours": 1, "tmp_critical_age_hours": 2},
            {"tmp_inner_prune_globs": ["/etc/passwd"]},
            {"tmp_inner_prune_globs": ["../escape"]},
        ):
            with self.assertRaises(ValueError, msg=str(bad)):
                parse_config_dict(
                    bad,
                    home=self.base,
                    cache_base=self.base / ".cache",
                    default_state_dir=self.base / ".state",
                )

    def test_cli_tmp_command(self) -> None:
        stale = self.root / "export_job_7"
        stale.mkdir()
        _age(stale)
        cfg = self.base / "config.toml"
        cfg.write_text(f'state_dir = "{self.base / "state"}"\ntmp_root = "{self.root}"\n', encoding="utf-8")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--config", str(cfg), "--json", "tmp", "--dry-run"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["removed"], 1)
        self.assertEqual(out["groups"][0]["pattern"], "export_job_N")
        self.assertTrue(stale.exists())
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--config", str(cfg), "tmp"])
        self.assertEqual(rc, 0)
        self.assertIn("removed 1 entries", buf.getvalue())
        self.assertFalse(stale.exists())

    def test_cli_tmp_and_clean_sweep_extra_tmp_roots(self) -> None:
        extra = self.base / "var_tmp"
        extra.mkdir()
        primary_stale = self.root / "run_1"
        primary_stale.mkdir()
        _age(primary_stale)
        extra_stale = extra / "sim-target-deadbeef"
        extra_stale.mkdir()
        _age(extra_stale)
        extra_fresh = extra / "sim-target-live"
        extra_fresh.mkdir()

        cfg = self.base / "config-extra.toml"
        cfg.write_text(
            f'state_dir = "{self.base / "state"}"\ntmp_root = "{self.root}"\ntmp_extra_roots = ["{extra}"]\n',
            encoding="utf-8",
        )
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--config", str(cfg), "--json", "tmp", "--dry-run"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["removed"], 2)
        self.assertEqual(len(out["roots"]), 2)
        self.assertTrue(primary_stale.exists() and extra_stale.exists())

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--config", str(cfg), "--json", "tmp"])
        self.assertEqual(rc, 0)
        self.assertFalse(primary_stale.exists())
        self.assertFalse(extra_stale.exists())
        self.assertTrue(extra_fresh.exists())

        # `file-sweep clean` also sweeps tmp_extra_roots.
        extra_stale_clean = extra / "sim-mutant-clean"
        extra_stale_clean.mkdir()
        _age(extra_stale_clean)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--config", str(cfg), "--json", "clean", "--no-measure"])
        self.assertEqual(rc, 0)
        clean_out = json.loads(buf.getvalue())
        self.assertEqual(clean_out["by_kind"]["tmp_stale"], 1)
        self.assertFalse(extra_stale_clean.exists())
        self.assertTrue(extra_fresh.exists())

        # Rejects home directory or ancestors of home in tmp_extra_roots.
        for bad in ({"tmp_extra_roots": ["~"]}, {"tmp_extra_roots": [str(self.base.parent)]}):
            with self.assertRaises(ValueError, msg=str(bad)):
                parse_config_dict(
                    bad,
                    home=self.base,
                    cache_base=self.base / ".cache",
                    default_state_dir=self.base / ".state",
                )

    def test_tmp_sweep_tolerates_concurrent_disappearance_and_cli_lock_skips_overlap(self) -> None:
        import fcntl

        stale = self.root / "vanished_entry"
        stale.mkdir()
        _age(stale)

        # Simulate another cleaner removing stale between lstat and rmtree: must not record an ERROR.
        class _RacyFs(LocalFilesystem):
            def rmtree(self, path: Path, *, allow_readonly_retry: bool = False) -> None:
                if path == stale:
                    super().rmtree(path, allow_readonly_retry=allow_readonly_retry)
                    raise FileNotFoundError(str(path))
                super().rmtree(path, allow_readonly_retry=allow_readonly_retry)

        res = sweep_tmp_entries(
            self.root,
            fs=_RacyFs(),
            proc=LocalProcessInspector(),
            clock=SystemClock(),
            age_hours=24.0,
            dry_run=False,
        )
        self.assertEqual(res.errors, [])

        # When sweep.lock is already held by another cleaner, `tmp` and `clean` skip cleanly (exit 0).
        state_dir = self.base / "locked_state"
        state_dir.mkdir()
        cfg = self.base / "locked.toml"
        cfg.write_text(f'state_dir = "{state_dir}"\ntmp_root = "{self.root}"\n', encoding="utf-8")
        lock_path = state_dir / "sweep.lock"
        with lock_path.open("w", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            for subcmd in ("tmp", "clean"):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli.main(["--config", str(cfg), "--json", subcmd])
                self.assertEqual(rc, 0)
                payload = json.loads(buf.getvalue())
                self.assertTrue(payload.get("skipped"), f"{subcmd} did not skip while sweep.lock was held: {payload}")


if __name__ == "__main__":
    unittest.main()
