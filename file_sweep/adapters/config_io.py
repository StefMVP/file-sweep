"""Filesystem and XDG environment adapter for loading and writing config.toml."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Any

from ..domain.config import DEFAULT_CONFIG_TEMPLATE, SweepConfig, parse_config_dict


def default_config_path(*, home: Path | None = None, env: dict[str, str] | None = None) -> Path:
    mapping = os.environ if env is None else env
    base = Path(mapping.get("XDG_CONFIG_HOME") or (home or Path.home()) / ".config")
    return base / "file-sweep" / "config.toml"


def default_state_dir(*, home: Path | None = None, env: dict[str, str] | None = None) -> Path:
    mapping = os.environ if env is None else env
    base = Path(mapping.get("XDG_STATE_HOME") or (home or Path.home()) / ".local" / "state")
    return base / "file-sweep"


def default_cache_dir(*, home: Path | None = None, env: dict[str, str] | None = None) -> Path:
    mapping = os.environ if env is None else env
    return Path(mapping.get("XDG_CACHE_HOME") or (home or Path.home()) / ".cache").resolve()


def load_config(
    config_path: Path | None = None,
    *,
    root_override: Path | None = None,
    idle_hours_override: float | None = None,
    home: Path | None = None,
    env: dict[str, str] | None = None,
) -> SweepConfig:
    resolved_home = (home or Path.home()).resolve()
    path = config_path or default_config_path(home=resolved_home, env=env)
    raw: dict[str, Any] = {}
    if path.exists():
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    return parse_config_dict(
        raw,
        home=resolved_home,
        cache_base=default_cache_dir(home=resolved_home, env=env),
        default_state_dir=default_state_dir(home=resolved_home, env=env),
        cwd=Path.cwd(),
        root_override=root_override,
        idle_hours_override=idle_hours_override,
    )


def write_default_config(config_path: Path | None = None, *, force: bool = False) -> Path:
    path = config_path or default_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not force:
        return path
    path.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8")
    return path
