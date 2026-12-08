import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from file_sweep.report import (
    cleanup_priorities,
    render_cleanup,
    ssd_ranking_section,
    ssd_rankings,
    stamp,
    write_report,
)


class ReportTest(unittest.TestCase):
    def test_scoped_report_cache_and_read_only_boundary(self):
        launcher = Path(__file__).resolve().parents[1] / "bin/file-sweep"
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            tree = home / "tree"
            tree.mkdir()
            first = tree / "<first>"
            first.write_bytes(b"x" * 1200000)
            outside = home / "outside"
            outside.write_bytes(b"x" * 2500000)
            state = home / "state"
            config = home / "config.toml"
            marker = home / "hook-called"
            config.write_text(
                f'roots = []\nstate_dir = "{state}"\nprune_docker = false\n'
                "prune_agent_sessions = false\n"
                f'external_hooks = [{{name="probe", command=["touch", "{marker}"], '
                f'dry_run_command=["touch", "{marker}"]}}]\n'
            )
            provider = home / ".local/lib/file_sweep_site.py"
            provider.parent.mkdir(parents=True)
            provider.write_text('raise RuntimeError("unexpected site provider execution")')
            env = dict(os.environ, HOME=td, XDG_CONFIG_HOME=td, XDG_STATE_HOME=td)

            def report(*options):
                output = subprocess.check_output(
                    [launcher, "--config", config, "report", "--json", *options],
                    cwd=home,
                    env=env,
                )
                return json.loads(output)

            data = report("--under", tree)
            self.assertEqual(data["report"], str(state / "report.html"))
            self.assertEqual(data["audit"]["roots"], [str(tree)])
            document = Path(data["report"]).read_text()
            self.assertIn("&lt;first&gt;", document)
            self.assertNotIn(str(outside), document)
            self.assertIn(stamp(int(first.stat().st_mtime)), document)
            newer = tree / "newer"
            newer.write_bytes(b"x" * 1800000)
            self.assertTrue(report("--under", tree)["inventory"]["cached"])
            custom = home / "custom" / "result.html"
            fresh = report("--under", tree, "--refresh", "--output", custom)
            self.assertFalse(fresh["inventory"]["cached"])
            self.assertIn(str(newer), custom.read_text())
            self.assertIn(str(outside), Path(report()["report"]).read_text())
            self.assertTrue(outside.exists())
            self.assertFalse(marker.exists())

    def test_certain_requires_complete_engine_evidence(self):
        candidate = {
            "provider": "docker",
            "kind": "docker_build_cache",
            "size_basis": "docker",
            "path": "/var/lib/docker/buildkit",
            "reason": "private unused Docker cache older than 24h",
            "timestamps": None,
            "apparent_bytes": 150_000_000,
            "exclusive_bytes": 150_000_000,
        }

        def certain(audit):
            return cleanup_priorities(audit, 0)["tiers"][0]["items"]

        self.assertEqual(len(certain({"top": [candidate], "errors": [], "retention_policy": {}})), 1)
        for changed in (
            {"kind": "cache_dump"},
            {"kind": "expired_snapshot"},
            {"kind": "rust_target"},
            {"provider": "retention"},
            {"size_basis": "du"},
            {"reason": "Docker estimate before the 24h age filter"},
            {"reason": "private unused Docker cache status unknown"},
            {"exclusive_bytes": 0},
        ):
            with self.subTest(changed=changed):
                self.assertFalse(certain({"top": [candidate | changed], "errors": [], "retention_policy": {}}))
        for partial in (
            None,
            {"top": [candidate]},
            {"errors": []},
            {"top": [candidate], "errors": ["offline"]},
        ):
            self.assertFalse(certain(partial))
            self.assertFalse(cleanup_priorities(partial, 0)["audit_available"])

    def test_group_dates_swap_branches_and_private_tiers(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            group = root / ".worktrees"
            child = group / "branch"
            child.mkdir(parents=True)
            swap = root / "swap"
            swap.touch()
            hdd = root / "other-drive"
            hdd.mkdir()
            backup = hdd / "backup.dump"
            backup.touch()
            rows = {
                str(p): {
                    "path": str(p),
                    "kind": "directory" if p.is_dir() else "file",
                    "bytes": i,
                }
                for i, p in enumerate([group, child, swap, backup], 1)
            }
            snapshot = {
                "rows": [rows[str(p)] for p in (group, child, backup)],
                "completed": 12,
                "drives": [{"rotational": True, "volumes": [{"mounts": [str(hdd)]}]}],
                "worktrees": {"rows": [{"path": str(child), "branch": "feature"}]},
            }
            data = ssd_rankings(
                rows,
                snapshot,
                {"overview": [group, child], "groups": [group]},
                [{"path": str(swap), "allocated": 4, "used": 1}],
            )
            self.assertEqual([r["path"] for r in data["overview"]], [str(group)])
            self.assertEqual([r["path"] for r in data["files"]], [str(swap)])
            detail = data["groups"][0]
            self.assertEqual(detail["directories"][0]["branch"], "feature")
            self.assertEqual(detail["folder"]["dates"][1], stamp(int(group.stat().st_mtime)))
            self.assertNotIn("dates", rows[str(group)])
            body = ssd_ranking_section(data)
            tiers = {
                "audit_available": True,
                "checked_at": 12,
                "tiers": [
                    {
                        "tier": 4,
                        "title": "Needs investigation",
                        "items": [
                            {
                                "path": str(backup),
                                "title": "<Backup>",
                                "bytes": 10,
                                "explanation": "Verify the backup.",
                                "size_basis": "Scan size",
                                "timestamps": {},
                            }
                        ],
                    }
                ],
            }
            output = root / "report.html"
            write_report(
                output,
                title="A & B",
                updated=12,
                links=[("#ssd", "Drive & files")],
                body='<section id="ssd">' + body + "</section>" + render_cleanup(tiers),
            )
            html = output.read_text()
            for expected in (
                "Active swap",
                "Git branch",
                "Tier 4",
                "&lt;Backup&gt;",
                backup.as_uri(),
                "Created Unknown",
                "Drive &amp; files",
                "<style>",
                "<script>",
                'id="ssd"',
                "<details",
                "A &amp; B",
            ):
                self.assertIn(expected, html)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
