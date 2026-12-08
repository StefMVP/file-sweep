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
from file_sweep.domain.tmp_sweep import name_pattern, sweep_tmp_entries
from file_sweep.domain.types import ActionOutcome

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
        self.assertEqual(name_pattern("svc-health-42"), "svc-health-N")
        self.assertEqual(name_pattern("bunx-1000-a1b2c3d4"), "bunx-N-*")
        self.assertEqual(name_pattern("node-compile-cache"), "node-compile-cache")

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


if __name__ == "__main__":
    unittest.main()
