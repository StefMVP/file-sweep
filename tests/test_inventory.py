import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


class InventoryTest(unittest.TestCase):
    def test_scan_reuses_then_refreshes_scoped_inventory(self):
        launcher = Path(__file__).resolve().parents[1] / "bin/file-sweep"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "work"
            folder = root / "folder"
            folder.mkdir(parents=True)
            first = folder / "one"
            first.write_bytes(b"a" * 1200000)
            env = dict(os.environ, XDG_STATE_HOME=td, XDG_CONFIG_HOME=td)

            def scan(*extra):
                raw = subprocess.check_output([launcher, "scan", "--json", "--under", root, *extra], env=env)
                return json.loads(raw)

            initial = scan()
            self.assertEqual(initial["inventory"]["files"][0][1], str(first))
            self.assertEqual(initial["inventory"]["folders"][0][1], str(folder))
            self.assertEqual(initial["audit"]["roots"], [str(root)])
            self.assertFalse(initial["inventory"]["cached"])
            times = initial["inventory"]["timestamps"][str(first)]
            self.assertEqual(set(times), {"created", "modified", "accessed"})
            self.assertEqual(times["modified"], int(first.stat().st_mtime))
            other = folder / "two"
            other.write_bytes(b"b" * 2500000)
            saved = scan()["inventory"]
            self.assertTrue(saved["cached"])
            self.assertEqual(saved["files"], initial["inventory"]["files"])
            fresh = scan("--refresh")["inventory"]
            self.assertFalse(fresh["cached"])
            self.assertEqual(fresh["files"][0][1], str(other))
