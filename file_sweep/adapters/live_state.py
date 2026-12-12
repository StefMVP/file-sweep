"""Fail-closed CLI and SQLite adapter querying live workspace spaces, terminals, and active job IDs."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

from ..domain.types import JobLiveState, LiveStateStatus, WorkspaceLiveState

TERMINAL_JOB_STATES: frozenset[str] = frozenset(
    {
        "delivered",
        "succeeded",
        "failed",
        "cancelled",
        "canceled",
        "done",
        "expired",
        "aborted",
    }
)


def parse_workspace_spaces_json(raw: str) -> frozenset[str]:
    """Parse workspace-list JSON (`{"spaces": [{"id": "..."}]}`) into live space IDs."""
    data: Any = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("spaces"), list):
        raise ValueError("workspace list output must be a JSON object with a 'spaces' array")
    space_ids: set[str] = set()
    for entry in data["spaces"]:
        if not isinstance(entry, dict):
            raise ValueError("workspace list spaces entry must be a JSON object")
        space_id = entry.get("id")
        if not isinstance(space_id, str) or not space_id.strip():
            raise ValueError("workspace list space entry missing non-empty string 'id'")
        space_ids.add(space_id.strip())
    return frozenset(space_ids)


def parse_live_terminal_cwds_json(raw: str) -> frozenset[Path]:
    """Parse terminal-list JSON (`{"terminals": [{"state": "live", "cwd": "..."}]}`) into live CWDs."""
    data: Any = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("terminals"), list):
        raise ValueError("terminal list output must be a JSON object with a 'terminals' array")
    cwds: set[Path] = set()
    for entry in data["terminals"]:
        if not isinstance(entry, dict):
            raise ValueError("terminal list entry must be a JSON object")
        state = str(entry.get("state", "")).strip().lower()
        if state != "live":
            continue
        raw_cwd = entry.get("cwd")
        if isinstance(raw_cwd, str) and raw_cwd.strip():
            with contextlib.suppress(OSError):
                cwds.add(Path(raw_cwd.strip()).expanduser().resolve(strict=False))
    return frozenset(cwds)


class CliSqliteLiveStateAdapter:
    """Queries live workspace state via configured CLI commands and active jobs via read-only SQLite; fails closed."""

    def __init__(self, *, timeout_sec: float = 5.0) -> None:
        self._timeout_sec = timeout_sec

    def _run_json_cmd(self, cmd: tuple[str, ...]) -> tuple[str | None, str]:
        if not cmd:
            return None, "live state command is not configured"
        try:
            proc = subprocess.run(
                list(cmd),
                capture_output=True,
                text=True,
                timeout=self._timeout_sec,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return None, f"{cmd[0]} failed: {exc}"
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            return None, f"{cmd[0]} exited {proc.returncode}" + (f": {detail}" if detail else "")
        return proc.stdout, ""

    def live_workspace_state(
        self,
        spaces_cmd: tuple[str, ...],
        terminals_cmd: tuple[str, ...] = (),
    ) -> WorkspaceLiveState:
        raw_spaces, err = self._run_json_cmd(spaces_cmd)
        if raw_spaces is None:
            return WorkspaceLiveState(status=LiveStateStatus.UNREACHABLE, error=err)
        try:
            space_ids = parse_workspace_spaces_json(raw_spaces)
        except ValueError as exc:
            return WorkspaceLiveState(status=LiveStateStatus.UNREACHABLE, error=f"invalid workspace JSON: {exc}")

        live_cwds: frozenset[Path] = frozenset()
        if terminals_cmd:
            raw_terms, term_err = self._run_json_cmd(terminals_cmd)
            if raw_terms is None:
                return WorkspaceLiveState(status=LiveStateStatus.UNREACHABLE, error=term_err)
            try:
                live_cwds = parse_live_terminal_cwds_json(raw_terms)
            except ValueError as exc:
                return WorkspaceLiveState(status=LiveStateStatus.UNREACHABLE, error=f"invalid terminals JSON: {exc}")

        return WorkspaceLiveState(
            status=LiveStateStatus.AVAILABLE,
            live_space_ids=space_ids,
            live_terminal_cwds=live_cwds,
        )

    def live_job_state(self, db_path: Path) -> JobLiveState:
        expanded = db_path.expanduser()
        if not expanded.is_file():
            return JobLiveState(
                status=LiveStateStatus.UNREACHABLE,
                error=f"job state DB is missing or unreadable: {expanded}",
            )
        uri = f"file:{expanded.resolve()}?mode=ro"
        try:
            with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=2.0)) as conn:
                tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
                if "jobs" not in tables:
                    return JobLiveState(
                        status=LiveStateStatus.UNREACHABLE,
                        error=f"job state DB missing expected 'jobs' table: {expanded}",
                    )
                active: set[str] = set()
                for job_id, state in conn.execute("SELECT id, state FROM jobs").fetchall():
                    if isinstance(job_id, str) and job_id and str(state or "").strip().lower() not in TERMINAL_JOB_STATES:
                        active.add(job_id)
                if "sandbox_tasks" in tables:
                    for task_id, state in conn.execute("SELECT id, state FROM sandbox_tasks").fetchall():
                        if isinstance(task_id, str) and task_id and str(state or "").strip().lower() not in TERMINAL_JOB_STATES:
                            active.add(task_id)
                return JobLiveState(status=LiveStateStatus.AVAILABLE, active_job_ids=frozenset(active))
        except (sqlite3.Error, OSError) as exc:
            return JobLiveState(
                status=LiveStateStatus.UNREACHABLE,
                error=f"failed to query job state DB {expanded}: {exc}",
            )
