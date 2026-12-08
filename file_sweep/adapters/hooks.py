"""External hook runner and optional local site-policy loader."""

from __future__ import annotations

import os
import runpy
import subprocess
from pathlib import Path
from typing import Any

from ..domain.config import ExternalHook
from ..domain.types import HookOutcome, HookStatus


class SubprocessHookRunner:
    """Runs configured external cleanup hooks as subprocesses."""

    def run(self, hooks: tuple[ExternalHook, ...], *, dry_run: bool) -> list[HookOutcome]:
        outcomes: list[HookOutcome] = []
        for hook in hooks:
            if dry_run and not hook.dry_run_command:
                outcomes.append(HookOutcome(name=hook.name, status=HookStatus.SKIPPED_DRY_RUN))
                continue
            cmd = hook.dry_run_command if (dry_run and hook.dry_run_command) else hook.command
            try:
                proc = subprocess.run(list(cmd), capture_output=True, text=True, timeout=600, check=False)
                outcomes.append(
                    HookOutcome(
                        name=hook.name,
                        status=HookStatus.OK if proc.returncode == 0 else HookStatus.FAILED,
                        returncode=proc.returncode,
                        output=(proc.stdout or proc.stderr)[-500:].strip(),
                    )
                )
            except (OSError, subprocess.SubprocessError) as exc:
                outcomes.append(HookOutcome(name=hook.name, status=HookStatus.ERROR, returncode=1, output=str(exc)))
        return outcomes


def load_site_provider(configured_path: Path | None = None) -> dict[str, Any] | None:
    env_override = os.environ.get("FILE_SWEEP_SITE_MODULE", "").strip()
    if env_override:
        path = Path(env_override).expanduser()
    elif configured_path is not None:
        path = configured_path
    else:
        path = Path.home() / ".local" / "lib" / "file_sweep_site.py"
    return runpy.run_path(str(path)) if path.is_file() else None
