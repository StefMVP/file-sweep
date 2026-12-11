"""Tests for protected report retention invariants, fail-closed pin errors, and TOCTOU rechecks."""

from __future__ import annotations

import http.server
import io
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from file_sweep.adapters.config_io import load_config
from file_sweep.cli import default_ports
from file_sweep.cli import main as cli_main
from file_sweep.domain.config import ReportRetentionPolicy, SweepConfig
from file_sweep.domain.engine import CleanupEngine
from file_sweep.domain.retention import DAY, report_id_for_path, scan_report_retention
from file_sweep.domain.safety import SafetyEvaluator
from file_sweep.domain.types import ActionOutcome


def _age_tree(path: Path, days_old: float) -> None:
    ts = time.time() - days_old * DAY
    if path.is_dir():
        for root, dirs, files in os.walk(path, topdown=False):
            r = Path(root)
            for name in files:
                os.utime(r / name, (ts, ts))
            for name in dirs:
                os.utime(r / name, (ts, ts))
        os.utime(path, (ts, ts))
    else:
        os.utime(path, (ts, ts))


class _PinsHttpServer:
    def __init__(self, *, status: int, body: bytes) -> None:
        self._status = status
        self._body = body
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address
        return f"http://{host}:{port}/api/reports/pins"

    def __enter__(self) -> _PinsHttpServer:
        status = self._status
        body = self._body

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)


class ReportRetentionInvariantTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name).resolve()
        self.reports_root = self.base / "local-reports"
        self.reports_root.mkdir()
        self.vault_root = self.base / "vault"
        self.vault_root.mkdir()
        self.pins_path = self.base / "pinned-reports.json"
        self.pins_path.write_text('{"pins": []}', encoding="utf-8")
        self.ports = default_ports()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _scan(
        self,
        *,
        roots: tuple[Path, ...] | None = None,
        days: float = 30.0,
        pins_path: Path | None = None,
        use_default_pins_path: bool = True,
        pins_url: str | None = None,
        saved_path: Path | None = None,
        saved_url: str | None = None,
        vault_roots: tuple[Path, ...] | None = None,
    ):
        target_roots = roots if roots is not None else (self.reports_root,)
        effective_pins = self.pins_path if use_default_pins_path else pins_path
        guard = SafetyEvaluator(allowed_roots=target_roots, fs=self.ports.fs, proc=self.ports.proc)
        return scan_report_retention(
            target_roots,
            retention_days=days,
            vault_roots=vault_roots if vault_roots is not None else (self.vault_root,),
            pins_path=effective_pins,
            pins_url=pins_url,
            saved_path=saved_path,
            saved_url=saved_url,
            guard=guard,
            fs=self.ports.fs,
            proc=self.ports.proc,
            git=self.ports.git,
            pin_store=self.ports.pins,
            sizer=self.ports.sizer,
            now=self.ports.clock.now(),
            home=self.base,
            measure_bytes=False,
        )

    def test_never_touches_notes_vault_even_if_configured_as_retention_root(self) -> None:
        old_note = self.vault_root / "old-note.md"
        old_note.write_text("# Keep me forever\n", encoding="utf-8")
        _age_tree(old_note, 120)

        scan = self._scan(roots=(self.vault_root, self.reports_root))
        self.assertEqual(scan.candidates, [])
        self.assertTrue(old_note.exists())

    def test_never_deletes_git_tracked_files_or_dirs(self) -> None:
        repo = self.base / "repo"
        rep_dir = repo / "reports"
        rep_dir.mkdir(parents=True)
        env = dict(
            os.environ,
            GIT_CONFIG_GLOBAL="/dev/null",
            GIT_CONFIG_NOSYSTEM="1",
            GIT_AUTHOR_NAME="Test",
            GIT_AUTHOR_EMAIL="test@example.com",
            GIT_COMMITTER_NAME="Test",
            GIT_COMMITTER_EMAIL="test@example.com",
        )
        subprocess.run(["git", "init", "-q", str(repo)], check=True, env=env)

        tracked_sub = rep_dir / "tracked-report"
        tracked_sub.mkdir()
        (tracked_sub / "report.html").write_text("<title>Tracked</title>", encoding="utf-8")
        (tracked_sub / "untracked-sibling.png").write_bytes(b"png")

        tracked_loose = rep_dir / "tracked.html"
        tracked_loose.write_text("<title>Tracked Loose</title>", encoding="utf-8")

        untracked_sub = rep_dir / "untracked-old"
        untracked_sub.mkdir()
        (untracked_sub / "report.html").write_text("<title>Untracked</title>", encoding="utf-8")

        subprocess.run(
            ["git", "-C", str(repo), "add", "reports/tracked-report/report.html", "reports/tracked.html"],
            check=True,
            env=env,
        )
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "track reports"], check=True, env=env)

        _age_tree(tracked_sub, 60)
        _age_tree(tracked_loose, 60)
        _age_tree(untracked_sub, 60)

        scan = self._scan(roots=(rep_dir,))
        self.assertEqual({c.path for c in scan.candidates}, {untracked_sub})
        prot_paths = {p.path for p in scan.protected}
        self.assertIn(tracked_sub, prot_paths)
        self.assertIn(tracked_loose, prot_paths)

    def test_pin_protection_by_id_and_abs_path_with_folder_sibling_protection(self) -> None:
        pinned_by_id_dir = self.reports_root / "pinned-by-id"
        pinned_by_id_dir.mkdir()
        html_a = pinned_by_id_dir / "report.html"
        html_a.write_text("<title>Pinned A</title>", encoding="utf-8")
        (pinned_by_id_dir / "screenshot.png").write_bytes(b"img-data")

        pinned_by_path_dir = self.reports_root / "pinned-by-path"
        pinned_by_path_dir.mkdir()
        html_b = pinned_by_path_dir / "index.html"
        html_b.write_text("<title>Pinned B</title>", encoding="utf-8")
        (pinned_by_path_dir / "trace.log").write_text("log", encoding="utf-8")

        unpinned_dir = self.reports_root / "old-unpinned"
        unpinned_dir.mkdir()
        (unpinned_dir / "report.html").write_text("<title>Old</title>", encoding="utf-8")

        pins_payload = {
            "pins": [
                {"id": report_id_for_path(html_a), "abs_path": "", "rel_path": "", "pinned_at": 1700000000},
                {
                    "id": "000000000000",
                    "abs_path": str(html_b),
                    "rel_path": "pinned-by-path/index.html",
                    "pinned_at": 1700000001,
                },
            ]
        }
        self.pins_path.write_text(json.dumps(pins_payload), encoding="utf-8")

        for d in (pinned_by_id_dir, pinned_by_path_dir, unpinned_dir):
            _age_tree(d, 45)

        scan = self._scan()
        self.assertEqual({c.path for c in scan.candidates}, {unpinned_dir})
        self.assertEqual({p.path for p in scan.protected}, {pinned_by_id_dir, pinned_by_path_dir})

    def test_fail_closed_on_corrupt_pins_file_or_failing_pins_http_endpoint(self) -> None:
        old_dir = self.reports_root / "old-report"
        old_dir.mkdir()
        html = old_dir / "report.html"
        html.write_text("<title>Old</title>", encoding="utf-8")
        _age_tree(old_dir, 60)

        # Corrupt JSON pins file MUST fail closed (zero candidates, non-empty errors)
        self.pins_path.write_text("{corrupt json", encoding="utf-8")
        corrupt_scan = self._scan()
        self.assertEqual(corrupt_scan.candidates, [])
        self.assertTrue(corrupt_scan.errors)
        self.assertTrue(old_dir.exists())

        # JSON object missing 'pins' key MUST fail closed
        self.pins_path.write_text('{"error": "unavailable"}', encoding="utf-8")
        missing_key_scan = self._scan()
        self.assertEqual(missing_key_scan.candidates, [])
        self.assertTrue(missing_key_scan.errors)

        # Missing configured pins file MUST fail closed
        self.pins_path.unlink()
        missing_file_scan = self._scan()
        self.assertEqual(missing_file_scan.candidates, [])
        self.assertTrue(missing_file_scan.errors)

        # Missing configured vault root MUST fail closed
        missing_vault_scan = self._scan(use_default_pins_path=False, pins_path=None, vault_roots=(self.base / "missing-vault",))
        self.assertEqual(missing_vault_scan.candidates, [])
        self.assertTrue(missing_vault_scan.errors)

        # Non-HTTP pins URL scheme MUST fail closed
        bad_scheme_scan = self._scan(use_default_pins_path=False, pins_path=None, pins_url="file:///etc/passwd")
        self.assertEqual(bad_scheme_scan.candidates, [])
        self.assertTrue(bad_scheme_scan.errors)

        # Failing configured HTTP pins URL MUST also fail closed
        with _PinsHttpServer(status=500, body=b"internal error") as srv:
            err_scan = self._scan(use_default_pins_path=False, pins_path=None, pins_url=srv.url)
            self.assertEqual(err_scan.candidates, [])
            self.assertTrue(err_scan.errors)

        # Working HTTP pins endpoint protects the pinned report
        payload = json.dumps({"pins": [{"id": report_id_for_path(html)}]}).encode("utf-8")
        with _PinsHttpServer(status=200, body=payload) as srv:
            ok_scan = self._scan(use_default_pins_path=False, pins_path=None, pins_url=srv.url)
            self.assertEqual(ok_scan.errors, [])
            self.assertEqual(ok_scan.candidates, [])
            self.assertEqual({p.path for p in ok_scan.protected}, {old_dir})

        # Symlinked report_retention_root MUST be skipped (never follow redirect)
        sym_root = self.base / "symlink-reports"
        sym_root.symlink_to(self.reports_root)
        sym_scan = self._scan(roots=(sym_root,), use_default_pins_path=False, pins_path=None)
        self.assertEqual(sym_scan.candidates, [])

    def test_toctou_recheck_blocks_delete_when_report_pinned_after_scan(self) -> None:
        target_dir = self.reports_root / "became-pinned"
        target_dir.mkdir()
        target_html = target_dir / "report.html"
        target_html.write_text("<title>Important</title>", encoding="utf-8")
        _age_tree(target_dir, 60)

        cfg = SweepConfig(
            roots=(),
            report_retention=ReportRetentionPolicy(
                roots=(self.reports_root,),
                days=30.0,
                vault_roots=(self.vault_root,),
                pins_path=self.pins_path,
                pins_url=None,
            ),
            state_dir=self.base / "state",
        )
        engine = CleanupEngine(self.ports)
        guard = SafetyEvaluator(allowed_roots=(self.reports_root,), fs=self.ports.fs, proc=self.ports.proc)
        scan = engine.scan(cfg, guard, home=self.base, include_system_providers=True)
        self.assertEqual([c.path for c in scan.candidates], [target_dir])

        # User pins the report AFTER scan and BEFORE execute
        self.pins_path.write_text(
            json.dumps({"pins": [{"id": report_id_for_path(target_html)}]}),
            encoding="utf-8",
        )
        rec = engine.execute(scan.candidates[0], guard, config=cfg, home=self.base, dry_run=False, measure_bytes=False)
        self.assertIs(rec.action, ActionOutcome.ERROR)
        self.assertTrue(target_dir.exists())

    def test_notes_and_todo_reference_protection_all_formats_and_siblings(self) -> None:
        dir_raw = self.reports_root / "via-raw-id"
        dir_raw.mkdir()
        html_raw = dir_raw / "report.html"
        html_raw.write_text("<title>Raw</title>", encoding="utf-8")
        (dir_raw / "evidence.png").write_bytes(b"123")

        dir_query = self.reports_root / "via-query-id"
        dir_query.mkdir()
        html_query = dir_query / "report.html"
        html_query.write_text("<title>Query</title>", encoding="utf-8")

        dir_file_url = self.reports_root / "via-file-url"
        dir_file_url.mkdir()
        html_file_url = dir_file_url / "analysis.html"
        html_file_url.write_text("<title>Analysis</title>", encoding="utf-8")
        (dir_file_url / "trace.mp4").write_bytes(b"mp4")

        dir_direct = self.reports_root / "via-direct-path"
        dir_direct.mkdir()
        (dir_direct / "RCA.txt").write_text("root cause", encoding="utf-8")
        (dir_direct / "report.html").write_text("<title>RCA</title>", encoding="utf-8")

        loose_html = self.reports_root / "keeper-audit.html"
        loose_html.write_text("<title>Keeper</title>", encoding="utf-8")
        loose_sibling = self.reports_root / "keeper-audit.png"
        loose_sibling.write_bytes(b"png")
        loose_sibling_dir = self.reports_root / "keeper-audit_files"
        loose_sibling_dir.mkdir()
        (loose_sibling_dir / "chart.svg").write_text("<svg/>", encoding="utf-8")

        expired_loose = self.reports_root / "stale-scratch.html"
        expired_loose.write_text("<title>Stale</title>", encoding="utf-8")
        expired_dir = self.reports_root / "stale-folder"
        expired_dir.mkdir()
        (expired_dir / "report.html").write_text("<title>Stale Folder</title>", encoding="utf-8")

        recent_dir = self.reports_root / "fresh-folder"
        recent_dir.mkdir()
        (recent_dir / "report.html").write_text("<title>Fresh</title>", encoding="utf-8")

        (self.vault_root / "TODO.md").write_text(
            f"- [ ] Review [Raw](http://127.0.0.1:8080/api/reports/{report_id_for_path(html_raw)}/raw#summary)\n"
            f"- [ ] Check http://127.0.0.1:8080/reports?r={report_id_for_path(html_query)}\n",
            encoding="utf-8",
        )
        ref_dir = self.vault_root / "Reference"
        ref_dir.mkdir()
        (ref_dir / "Keepers.md").write_text(
            f"Analysis: [analysis](file://{html_file_url})\n"
            f"RCA log: `{dir_direct / 'RCA.txt'}`\n"
            f"Loose keeper: `{loose_html}`\n",
            encoding="utf-8",
        )

        for target in (
            dir_raw,
            dir_query,
            dir_file_url,
            dir_direct,
            loose_html,
            loose_sibling,
            loose_sibling_dir,
            expired_loose,
            expired_dir,
        ):
            _age_tree(target, 45)
        _age_tree(recent_dir, 5)

        scan = self._scan()
        self.assertEqual({c.path for c in scan.candidates}, {expired_loose, expired_dir})
        self.assertEqual(scan.recent_count, 1)
        prot_paths = {p.path for p in scan.protected}
        for expected in (dir_raw, dir_query, dir_file_url, dir_direct, loose_html, loose_sibling, loose_sibling_dir):
            self.assertIn(expected, prot_paths)

    def test_cli_reports_dry_run_and_apply_preserves_protected_and_deletes_expired(self) -> None:
        protected_dir = self.reports_root / "keep-me"
        protected_dir.mkdir()
        keep_html = protected_dir / "report.html"
        keep_html.write_text("<title>Keep</title>", encoding="utf-8")
        (protected_dir / "proof.png").write_bytes(b"img")

        expired_dir = self.reports_root / "drop-me"
        expired_dir.mkdir()
        (expired_dir / "report.html").write_text("<title>Drop</title>", encoding="utf-8")

        self.pins_path.write_text(
            json.dumps(
                {
                    "pins": [
                        {
                            "id": report_id_for_path(keep_html),
                            "abs_path": str(keep_html),
                            "rel_path": "keep-me/report.html",
                            "pinned_at": 1,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        _age_tree(protected_dir, 60)
        _age_tree(expired_dir, 60)

        cfg_path = self.base / "config.toml"
        cfg_path.write_text(
            f'roots = ["{self.base}"]\n'
            f'state_dir = "{self.base / "state"}"\n'
            f'report_retention_roots = ["{self.reports_root}"]\n'
            f"report_retention_days = 30\n"
            f'report_vault_roots = ["{self.vault_root}"]\n'
            f'report_pins_path = "{self.pins_path}"\n',
            encoding="utf-8",
        )

        cfg = load_config(cfg_path)
        self.assertEqual(cfg.report_retention.days, 30.0)
        self.assertEqual(cfg.report_retention.roots, (self.reports_root,))
        self.assertIsNone(cfg.report_retention.pins_url)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["reports", "--config", str(cfg_path), "--dry-run", "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue(protected_dir.exists())
        self.assertTrue(expired_dir.exists())

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["reports", "--config", str(cfg_path), "--apply", "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue(protected_dir.exists())
        self.assertTrue((protected_dir / "proof.png").exists())
        self.assertFalse(expired_dir.exists())

    def test_saved_reports_in_combined_pins_file_and_separate_sources_are_protected(self) -> None:
        saved_by_id_dir = self.reports_root / "saved-by-id"
        saved_by_id_dir.mkdir()
        saved_html_a = saved_by_id_dir / "report.html"
        saved_html_a.write_text("<title>Saved A</title>", encoding="utf-8")
        (saved_by_id_dir / "chart.png").write_bytes(b"img")

        saved_by_path_loose = self.reports_root / "saved-loose.html"
        saved_by_path_loose.write_text("<title>Saved Loose</title>", encoding="utf-8")
        saved_sibling = self.reports_root / "saved-loose.png"
        saved_sibling.write_bytes(b"png")

        separate_saved_dir = self.reports_root / "saved-separate"
        separate_saved_dir.mkdir()
        separate_html = separate_saved_dir / "report.html"
        separate_html.write_text("<title>Saved Separate</title>", encoding="utf-8")

        http_saved_dir = self.reports_root / "saved-http"
        http_saved_dir.mkdir()
        http_html = http_saved_dir / "report.html"
        http_html.write_text("<title>Saved HTTP</title>", encoding="utf-8")

        unprotected_dir = self.reports_root / "expired-unprotected"
        unprotected_dir.mkdir()
        (unprotected_dir / "report.html").write_text("<title>Expired</title>", encoding="utf-8")

        self.pins_path.write_text(
            json.dumps(
                {
                    "pins": [],
                    "saved": [
                        {"id": report_id_for_path(saved_html_a), "abs_path": "", "rel_path": "", "saved_at": 1700000000},
                        {
                            "id": "000000000000",
                            "abs_path": str(saved_by_path_loose),
                            "rel_path": "saved-loose.html",
                            "saved_at": 1700000001,
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        separate_saved_path = self.base / "saved-reports.json"
        separate_saved_path.write_text(
            json.dumps({"saved": [{"id": report_id_for_path(separate_html), "abs_path": str(separate_html)}]}),
            encoding="utf-8",
        )

        for target in (
            saved_by_id_dir,
            saved_by_path_loose,
            saved_sibling,
            separate_saved_dir,
            http_saved_dir,
            unprotected_dir,
        ):
            _age_tree(target, 60)

        http_payload = json.dumps({"saved": [{"id": report_id_for_path(http_html)}]}).encode("utf-8")
        with _PinsHttpServer(status=200, body=http_payload) as srv:
            scan = self._scan(saved_path=separate_saved_path, saved_url=srv.url)
        self.assertEqual(scan.errors, [])
        self.assertEqual({c.path for c in scan.candidates}, {unprotected_dir})
        by_path = {p.path: p.reasons for p in scan.protected}
        self.assertIn("saved report", by_path[saved_by_id_dir])
        self.assertIn("saved report", by_path[saved_by_path_loose])
        self.assertIn("saved report", by_path[separate_saved_dir])
        self.assertIn("saved report", by_path[http_saved_dir])
        self.assertTrue(any("saved report" in r for r in by_path[saved_sibling]))

        # Missing separate saved file or failing saved HTTP URL MUST fail closed
        missing_saved_scan = self._scan(saved_path=self.base / "missing-saved.json")
        self.assertEqual(missing_saved_scan.candidates, [])
        self.assertTrue(missing_saved_scan.errors)
        with _PinsHttpServer(status=500, body=b"boom") as srv:
            err_saved_scan = self._scan(saved_url=srv.url)
            self.assertEqual(err_saved_scan.candidates, [])
            self.assertTrue(err_saved_scan.errors)

    def test_toctou_recheck_blocks_delete_when_report_saved_after_scan(self) -> None:
        target_dir = self.reports_root / "became-saved"
        target_dir.mkdir()
        target_html = target_dir / "report.html"
        target_html.write_text("<title>Keep Later</title>", encoding="utf-8")
        _age_tree(target_dir, 60)

        cfg = SweepConfig(
            roots=(),
            report_retention=ReportRetentionPolicy(
                roots=(self.reports_root,),
                days=30.0,
                vault_roots=(self.vault_root,),
                pins_path=self.pins_path,
                pins_url=None,
            ),
            state_dir=self.base / "state",
        )
        engine = CleanupEngine(self.ports)
        guard = SafetyEvaluator(allowed_roots=(self.reports_root,), fs=self.ports.fs, proc=self.ports.proc)
        scan = engine.scan(cfg, guard, home=self.base, include_system_providers=True)
        self.assertEqual([c.path for c in scan.candidates], [target_dir])

        # User saves the report AFTER scan and BEFORE execute
        self.pins_path.write_text(
            json.dumps({"pins": [], "saved": [{"id": report_id_for_path(target_html)}]}),
            encoding="utf-8",
        )
        rec = engine.execute(scan.candidates[0], guard, config=cfg, home=self.base, dry_run=False, measure_bytes=False)
        self.assertIs(rec.action, ActionOutcome.ERROR)
        self.assertTrue(target_dir.exists())


if __name__ == "__main__":
    unittest.main()
