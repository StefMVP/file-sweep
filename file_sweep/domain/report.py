"""Pure report-model logic: explicit CleanupTier classification and SSD ranking selection."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .config import expand_lexical_path
from .types import BUILD_ARTIFACT_KINDS, CandidateKind, CleanupTier, MeasureSource, ProviderKind

DATE_FIELDS = ("created", "modified", "accessed")
_DOCKER_FILTERED_REASON_RE = re.compile(
    r"(?:private )?unused Docker (?:build )?cache older than [1-9][0-9]*h"
    r"|unused Docker images older than [1-9][0-9]*h \(excluding keep=true\)"
    r"|unreferenced anonymous Docker volumes \(excluding keep=true\)"
)
_DOCKER_KINDS = frozenset(
    {
        CandidateKind.DOCKER_BUILD_CACHE.value,
        CandidateKind.DOCKER_UNUSED_IMAGES.value,
        CandidateKind.DOCKER_UNUSED_VOLUMES.value,
    }
)


def cleanup_priorities(audit: dict[str, Any] | None, checked_at: float | None) -> dict[str, Any]:
    """Classify audit findings into explicit confidence tiers."""
    tiers: list[dict[str, Any]] = [{"tier": int(tier), "title": tier.title, "items": []} for tier in CleanupTier]
    data = audit or {}
    available = data.get("errors") == [] and isinstance(data.get("top"), list)
    build_kind_values = {k.value for k in BUILD_ARTIFACT_KINDS}
    for row in data["top"] if available else ():
        kind = row["kind"]
        source = row.get("size_basis")
        tier = CleanupTier.NEEDS_INVESTIGATION
        explanation = row["reason"]
        age_filtered_ok = (
            row["age_filtered"]
            if isinstance(row.get("age_filtered"), bool)
            else bool(_DOCKER_FILTERED_REASON_RE.fullmatch(explanation))
        )
        if (
            kind in _DOCKER_KINDS
            and row.get("provider") == ProviderKind.DOCKER.value
            and source == MeasureSource.DOCKER.value
            and age_filtered_ok
            and row["exclusive_bytes"] == row["apparent_bytes"] > 0
        ):
            tier = CleanupTier.CERTAIN
        elif kind in build_kind_values:
            tier = CleanupTier.POSSIBLE
            explanation += ". Verify that this directory contains only rebuildable output."

        size = row["exclusive_bytes"] if source == MeasureSource.BTRFS.value else row["apparent_bytes"]
        basis = {
            MeasureSource.DOCKER.value: "Docker estimate",
            MeasureSource.BTRFS.value: "Extent estimate",
            MeasureSource.DU.value: "Apparent size",
            MeasureSource.STAT.value: "File size",
        }.get(source, "Unmeasured")
        if basis == "Unmeasured":
            size = None
        tiers[int(tier) - 1]["items"].append(
            {
                "path": row["path"],
                "bytes": size,
                "size_basis": basis,
                "title": (f"Merged branch {row['branch']}" if row.get("branch") else kind.replace("_", " ").capitalize()),
                "explanation": explanation,
                "timestamps": row.get("timestamps"),
            }
        )
    return {
        "audit_available": available,
        "checked_at": checked_at,
        "retention_policy": data.get("retention_policy", {}),
        "tiers": tiers,
    }


def select_ssd_rankings(
    rows: dict[str, dict[str, Any]],
    snapshot: dict[str, Any],
    settings: dict[str, Any],
    active_swap: list[dict[str, Any]],
    *,
    home: Path,
    read_times: Callable[[list[str]], dict[str, dict[str, Any]]],
    format_stamp: Callable[[float | None], str],
) -> dict[str, Any]:
    """Select bounded SSD tables from a saved scan snapshot (pure over injected home/time callbacks)."""
    hdd_mounts = [
        Path(m)
        for disk in snapshot.get("drives", [])
        if disk.get("rotational")
        for volume in disk["volumes"]
        for m in (volume.get("mounts") or [volume["mount"]])
    ]
    ssd_rows = [
        rows[r["path"]]
        for r in snapshot["rows"]
        if r["path"] in rows and not any(Path(r["path"]).is_relative_to(m) for m in hdd_mounts)
    ]
    indexed = {r["path"]: dict(r) for r in ssd_rows}
    for entry in active_swap:
        path = entry["path"]
        row = dict(rows.get(path, {}))
        row.update(
            path=path,
            kind="file",
            active_swap=True,
            bytes=entry.get("allocated", row.get("bytes", entry.get("bytes"))),
            swap_used=entry.get("used", row.get("swap_used")),
        )
        indexed[path] = row
    ranked = sorted(indexed.values(), key=lambda r: (-r["bytes"], r["path"]))
    registered = {r["path"]: r["branch"] for r in (snapshot.get("worktrees") or {}).get("rows", []) if r.get("branch")}
    overview_paths = settings.get("overview") or [
        r["path"] for r in ranked if r["kind"] == "directory" and Path(r["path"]).parent == home
    ]
    overview: list[dict[str, Any]] = []
    for path in sorted(
        {expand_lexical_path(str(p), home=home) for p in overview_paths},
        key=lambda p: (len(p.parts), str(p)),
    ):
        overview_row = indexed.get(str(path))
        if overview_row and overview_row["kind"] == "directory" and not any(path.is_relative_to(r["path"]) for r in overview):
            overview.append(overview_row)

    groups: list[dict[str, Any]] = []
    for folder in dict.fromkeys(expand_lexical_path(str(p), home=home) for p in settings.get("groups", [])):
        children = [r for r in ranked if folder in Path(r["path"]).parents]
        directories = [r for r in children if r["kind"] == "directory" and Path(r["path"]).parent == folder]
        if len(directories) == 1:
            only_child = Path(directories[0]["path"])
            directories += [r for r in children if r["kind"] == "directory" and Path(r["path"]).parent == only_child]
        groups.append(
            {
                "path": str(folder),
                "folder": indexed.get(str(folder)),
                "directories": [dict(r, branch=registered.get(r["path"])) for r in directories[:15]],
                "files": [r for r in children if r["kind"] == "file"][:15],
            }
        )
    data = {
        "measured_at": snapshot["completed"],
        "read_errors": snapshot.get("error_count", 0),
        "size_basis": "saved scan, may include shared extents",
        "overview": sorted(overview, key=lambda r: (-r["bytes"], r["path"]))[:15],
        "files": [r for r in ranked if r["kind"] == "file"][:15],
        "groups": groups,
    }
    displayed = data["overview"] + data["files"]
    for group in groups:
        if group["folder"]:
            displayed.append(group["folder"])
        displayed.extend(group["directories"] + group["files"])
    times = read_times([row["path"] for row in displayed])
    for row in displayed:
        row["dates"] = [format_stamp(times.get(row["path"], {}).get(key)) for key in DATE_FIELDS]
    return data
