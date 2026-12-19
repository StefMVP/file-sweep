"""Docker Engine adapter for idle build-cache, unused-image, and anonymous-volume pruning."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any, assert_never

from ..domain.types import DockerCacheSummary, DockerResourceKind

_DOCKER_SIZE_RE = re.compile(r"([0-9.]+)\s*([kKmMgGtT]?B)")
_ANONYMOUS_VOLUME_LABEL = "com.docker.volume.anonymous"


def parse_docker_size(text: str) -> int:
    match = _DOCKER_SIZE_RE.match(text.strip())
    if not match:
        return 0
    val = float(match.group(1))
    unit = match.group(2).upper()
    mult = {"B": 1, "KB": 1000, "MB": 1000**2, "GB": 1000**3, "TB": 1000**4}.get(unit, 1)
    return int(val * mult)


def idle_docker_bytes(records: list[dict[str, Any]], cutoff: float) -> int:
    """Total bytes of unused BuildKit cache entries older than `cutoff` (matching `builder prune --all --filter until=`)."""
    total = 0
    for record in records:
        if record.get("InUse"):
            continue
        last_use = record.get("LastUsedAt") or record.get("CreatedAt")
        if isinstance(last_use, str) and last_use and datetime.fromisoformat(last_use).timestamp() < cutoff:
            total += max(0, int(record.get("Size", 0)))
    return total


def idle_docker_image_bytes(records: list[dict[str, Any]], cutoff: float) -> int:
    """Unique bytes of unreferenced Docker images older than `cutoff` without label `keep=true`."""
    total = 0
    for record in records:
        if int(record.get("Containers", 0)) > 0:
            continue
        labels = record.get("Labels") or {}
        if isinstance(labels, dict) and labels.get("keep") == "true":
            continue
        created = record.get("Created")
        if not isinstance(created, (int, float)) or float(created) >= cutoff:
            continue
        size = max(0, int(record.get("Size", 0)))
        shared = int(record.get("SharedSize", -1))
        total += max(0, size - shared) if shared >= 0 else size
    return total


def idle_docker_volume_bytes(records: list[dict[str, Any]]) -> int:
    """Total bytes of unreferenced anonymous Docker volumes without label `keep=true`."""
    total = 0
    for record in records:
        labels = record.get("Labels") or {}
        if not isinstance(labels, dict) or _ANONYMOUS_VOLUME_LABEL not in labels or labels.get("keep") == "true":
            continue
        usage = record.get("UsageData") or {}
        if isinstance(usage, dict) and int(usage.get("RefCount", 1)) == 0:
            total += max(0, int(usage.get("Size", 0)))
    return total


class DockerCliAdapter:
    """Queries local Docker Engine usage and prunes idle build cache, unused images, and anonymous volumes."""

    def available(self) -> bool:
        return shutil.which("docker") is not None

    def root_dir(self) -> Path | None:
        if not self.available():
            return None
        try:
            out = subprocess.check_output(
                ["docker", "info", "--format", "{{.DockerRootDir}}"],
                text=True,
                stderr=subprocess.PIPE,
                timeout=5,
            ).strip()
            return Path(out) if out else None
        except (OSError, subprocess.SubprocessError):
            return None

    def _unix_socket_df(self, df_type: str) -> dict[str, Any] | None:
        if not shutil.which("curl"):
            return None
        try:
            endpoint = os.environ.get("DOCKER_HOST") if not os.environ.get("DOCKER_CONTEXT") else None
            if not endpoint:
                endpoint = subprocess.check_output(
                    ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
                    text=True,
                    stderr=subprocess.PIPE,
                    timeout=5,
                ).strip()
            if not endpoint.startswith("unix://"):
                return None
            raw = subprocess.check_output(
                [
                    "curl",
                    "--disable",
                    "--silent",
                    "--show-error",
                    "--fail",
                    "--noproxy",
                    "*",
                    "--unix-socket",
                    endpoint.removeprefix("unix://"),
                    "--max-time",
                    "10",
                    f"http://localhost/v1.42/system/df?type={df_type}",
                ],
                stderr=subprocess.PIPE,
                timeout=12,
            )
            payload = json.loads(raw)
            return payload if isinstance(payload, dict) else None
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            return None

    def _cli_df_row(self, row_type: str) -> dict[str, Any] | None:
        output = subprocess.check_output(
            ["docker", "system", "df", "--format", "{{json .}}"],
            text=True,
            stderr=subprocess.PIPE,
            timeout=45,
        )
        for line in output.splitlines():
            row = json.loads(line)
            if isinstance(row, dict) and row.get("Type") == row_type:
                return row
        return None

    def resource_summary(self, resource: DockerResourceKind, idle_hours: int) -> DockerCacheSummary:
        docker_root = self.root_dir()
        hours = max(1, int(idle_hours))
        cutoff = time.time() - hours * 3600

        match resource:
            case DockerResourceKind.BUILD_CACHE:
                path = (docker_root / "buildkit") if docker_root is not None else Path("docker-build-cache")
                payload = self._unix_socket_df("build-cache")
                if payload is not None:
                    records = payload.get("BuildCache") or []
                    return DockerCacheSummary(
                        reclaimable_bytes=idle_docker_bytes(records, cutoff),
                        reason=f"unused Docker build cache older than {hours}h",
                        root_path=path,
                        age_filtered=True,
                    )
                row = self._cli_df_row("Build Cache")
                if row is not None:
                    reclaim = parse_docker_size(str(row["Reclaimable"]).split()[0])
                    return DockerCacheSummary(
                        reclaimable_bytes=reclaim,
                        reason=f"Docker build cache estimate before the {hours}h age filter",
                        root_path=path,
                        age_filtered=False,
                    )
                raise ValueError("Docker returned no build cache summary")

            case DockerResourceKind.UNUSED_IMAGES:
                path = (docker_root / "image") if docker_root is not None else Path("docker-images")
                payload = self._unix_socket_df("image")
                if payload is not None:
                    records = payload.get("Images") or []
                    return DockerCacheSummary(
                        reclaimable_bytes=idle_docker_image_bytes(records, cutoff),
                        reason=f"unused Docker images older than {hours}h (excluding keep=true)",
                        root_path=path,
                        age_filtered=True,
                    )
                row = self._cli_df_row("Images")
                if row is not None:
                    reclaim = parse_docker_size(str(row["Reclaimable"]).split()[0])
                    return DockerCacheSummary(
                        reclaimable_bytes=reclaim,
                        reason=f"Docker images estimate before the {hours}h age filter",
                        root_path=path,
                        age_filtered=False,
                    )
                raise ValueError("Docker returned no image summary")

            case DockerResourceKind.UNUSED_VOLUMES:
                path = (docker_root / "volumes") if docker_root is not None else Path("docker-volumes")
                payload = self._unix_socket_df("volume")
                if payload is not None:
                    records = payload.get("Volumes") or []
                    return DockerCacheSummary(
                        reclaimable_bytes=idle_docker_volume_bytes(records),
                        reason="unreferenced anonymous Docker volumes (excluding keep=true)",
                        root_path=path,
                        age_filtered=True,
                    )
                row = self._cli_df_row("Local Volumes")
                if row is not None:
                    reclaim = parse_docker_size(str(row["Reclaimable"]).split()[0])
                    return DockerCacheSummary(
                        reclaimable_bytes=reclaim,
                        reason="Docker unreferenced anonymous volumes estimate",
                        root_path=path,
                        age_filtered=False,
                    )
                raise ValueError("Docker returned no volume summary")

            case _ as unreachable:
                assert_never(unreachable)

    def prune_resource(self, resource: DockerResourceKind, idle_hours: int) -> None:
        hours = max(1, int(idle_hours))
        match resource:
            case DockerResourceKind.BUILD_CACHE:
                cmd = ["docker", "builder", "prune", "--all", "--force", "--filter", f"until={hours}h"]
            case DockerResourceKind.UNUSED_IMAGES:
                cmd = [
                    "docker",
                    "image",
                    "prune",
                    "--all",
                    "--force",
                    "--filter",
                    f"until={hours}h",
                    "--filter",
                    "label!=keep=true",
                ]
            case DockerResourceKind.UNUSED_VOLUMES:
                # Never pass --all to volume prune: remove unreferenced anonymous volumes only.
                cmd = ["docker", "volume", "prune", "--force", "--filter", "label!=keep=true"]
            case _ as unreachable:
                assert_never(unreachable)
        subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=300)
