"""Microsandbox CLI adapter for local base snapshot retention."""

from __future__ import annotations

import json
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any

from ..domain.types import SnapshotRecord

_DIGEST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{2,128}$")


def _msb_json(*args: str) -> Any:
    return json.loads(
        subprocess.check_output(
            ["msb", *args, "--format", "json"],
            stderr=subprocess.PIPE,
            timeout=15,
        )
    )


class MicrosandboxCliAdapter:
    """Real `msb` subprocess adapter implementing SnapshotPort."""

    def has_active_sandboxes(self) -> bool:
        return _msb_json("list") != []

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
                    availability=str(row.get("availability", "")),
                    locality=str(row.get("locality", "")),
                    scope=str(row.get("scope", "")),
                    fmt=str(row.get("format", "")),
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
