"""Microsandbox CLI adapter for local base snapshot retention."""

from __future__ import annotations

import json
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any

from ..domain.types import (
    LiveStateStatus,
    SnapshotAvailability,
    SnapshotFormat,
    SnapshotLocality,
    SnapshotRecord,
    SnapshotScope,
    SnapshotUsage,
)

_DIGEST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{2,128}$")


def _msb_json(*args: str) -> Any:
    return json.loads(
        subprocess.check_output(
            ["msb", *args, "--format", "json"],
            stderr=subprocess.PIPE,
            timeout=15,
        )
    )


def extract_sandbox_snapshot_parents(inspect_payload: object) -> frozenset[str]:
    """Extract every snapshot_parent referenced by a sandbox inspect payload (active and configured)."""
    if not isinstance(inspect_payload, dict):
        raise ValueError("msb inspect payload must be a JSON object")
    refs: set[str] = set()
    for section_key in ("active_config", "config"):
        section = inspect_payload.get(section_key)
        if section is None:
            continue
        if not isinstance(section, dict):
            raise ValueError(f"msb inspect {section_key} must be an object or null")
        parent = section.get("snapshot_parent")
        if isinstance(parent, str) and parent.strip():
            refs.add(parent.strip())
    return frozenset(refs)


class MicrosandboxCliAdapter:
    """Real `msb` subprocess adapter implementing SnapshotPort."""

    def sandbox_snapshot_usage(self) -> SnapshotUsage:
        """Inspect every existing sandbox (running and stopped) and fail closed on any probe error."""
        try:
            sandboxes = _msb_json("list")
            if not isinstance(sandboxes, list):
                return SnapshotUsage(status=LiveStateStatus.UNREACHABLE, error="msb list did not return a JSON array")
            refs: set[str] = set()
            for row in sandboxes:
                if not isinstance(row, dict) or not isinstance(row.get("name"), str) or not row["name"].strip():
                    return SnapshotUsage(status=LiveStateStatus.UNREACHABLE, error="msb list row missing sandbox name")
                inspect_payload = _msb_json("inspect", row["name"].strip())
                refs.update(extract_sandbox_snapshot_parents(inspect_payload))
            return SnapshotUsage(status=LiveStateStatus.AVAILABLE, referenced_snapshot_ids=frozenset(refs))
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            return SnapshotUsage(status=LiveStateStatus.UNREACHABLE, error=str(exc))

    def list_snapshots(self) -> tuple[SnapshotRecord, ...]:
        rows = _msb_json("snapshot", "list")
        records: list[SnapshotRecord] = []
        for row in rows:
            records.append(
                SnapshotRecord(
                    group=str(row.get("group", "")),
                    snapshot_id=str(row["snapshot_id"]),
                    artifact_path=Path(str(row["artifact_path"])),
                    digest=str(row["digest"]),
                    descriptor_digest=str(row.get("descriptor_digest", "")),
                    parent_digest=str(row.get("parent_digest") or ""),
                    created_at=datetime.fromisoformat(str(row["created_at"])).timestamp(),
                    availability=SnapshotAvailability.parse(row.get("availability", "")),
                    locality=SnapshotLocality.parse(row.get("locality", "")),
                    scope=SnapshotScope.parse(row.get("scope", "")),
                    fmt=SnapshotFormat.parse(row.get("format", "")),
                )
            )
        return tuple(records)

    def group_head(self, group: str) -> str | None:
        payload = _msb_json("snapshot", "head", group)
        head = payload.get("head")
        return str(head) if head else None

    def remove_snapshot(self, digest: str) -> None:
        if not _DIGEST_RE.fullmatch(digest):
            raise ValueError(f"invalid snapshot digest: {digest!r}")
        subprocess.run(
            ["msb", "snapshot", "remove", "--", digest],
            check=True,
            capture_output=True,
            text=True,
            timeout=300,
        )
