"""Docker Engine adapter for idle build-cache measurement and pruning."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path

from ..domain.types import DockerCacheSummary

_DOCKER_SIZE_RE = re.compile(r"([0-9.]+)\s*([kKmMgGtT]?B)")


def parse_docker_size(text: str) -> int:
    match = _DOCKER_SIZE_RE.match(text.strip())
    if not match:
        return 0
    val = float(match.group(1))
    unit = match.group(2).upper()
    mult = {"B": 1, "KB": 1000, "MB": 1000**2, "GB": 1000**3, "TB": 1000**4}.get(unit, 1)
    return int(val * mult)


def idle_docker_bytes(records: list[dict], cutoff: float) -> int:
    total = 0
    for record in records:
        if record["InUse"] or record["Shared"]:
            continue
        last_use = record["LastUsedAt"] or record["CreatedAt"]
        if datetime.fromisoformat(last_use).timestamp() < cutoff:
            total += int(record["Size"])
    return total


class DockerCliAdapter:
    """Queries local Docker Engine build-cache usage and prunes idle layers."""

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

    def build_cache_summary(self, idle_hours: int) -> DockerCacheSummary:
        docker_root = self.root_dir()
        cache_path = (docker_root / "buildkit") if docker_root is not None else Path("docker-build-cache")

        if shutil.which("curl"):
            try:
                endpoint = os.environ.get("DOCKER_HOST") if not os.environ.get("DOCKER_CONTEXT") else None
                if not endpoint:
                    endpoint = subprocess.check_output(
                        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
                        text=True,
                        stderr=subprocess.PIPE,
                        timeout=5,
                    ).strip()
                if endpoint.startswith("unix://"):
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
                            "8",
                            "http://localhost/v1.42/system/df?type=build-cache",
                        ],
                        stderr=subprocess.PIPE,
                        timeout=10,
                    )
                    records = json.loads(raw)["BuildCache"] or []
                    cutoff = time.time() - idle_hours * 3600
                    reclaim = idle_docker_bytes(records, cutoff)
                    return DockerCacheSummary(
                        reclaimable_bytes=reclaim,
                        reason=f"private unused Docker cache older than {idle_hours}h",
                        root_path=cache_path,
                        age_filtered=True,
                    )
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                pass

        output = subprocess.check_output(
            ["docker", "system", "df", "--format", "{{json .}}"],
            text=True,
            stderr=subprocess.PIPE,
            timeout=45,
        )
        for line in output.splitlines():
            row = json.loads(line)
            if row.get("Type") == "Build Cache":
                reclaim = parse_docker_size(str(row["Reclaimable"]).split()[0])
                return DockerCacheSummary(
                    reclaimable_bytes=reclaim,
                    reason=f"Docker estimate before the {idle_hours}h age filter",
                    root_path=cache_path,
                    age_filtered=False,
                )
        raise ValueError("Docker returned no build cache summary")

    def prune_build_cache(self, idle_hours: int) -> None:
        subprocess.run(
            ["docker", "builder", "prune", "--force", "--filter", f"until={max(1, int(idle_hours))}h"],
            check=True,
            capture_output=True,
            text=True,
            timeout=300,
        )
