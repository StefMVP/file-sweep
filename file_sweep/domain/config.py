"""Pure, validated configuration domain models and parser (zero OS env or file I/O)."""

from __future__ import annotations

import math
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .types import BUILD_ARTIFACT_KINDS, CandidateKind, DockerResourceKind

GROUP_NAME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")
GROUP_PATTERN_RE = re.compile(r"[a-zA-Z0-9*?_-][a-zA-Z0-9*?._-]*")


@dataclass(frozen=True)
class BuildArtifactRule:
    dir_name: str
    marker_file: str = ""
    kind: CandidateKind = CandidateKind.CUSTOM_BUILD_ARTIFACT
    max_depth: int = 2


DEFAULT_BUILD_ARTIFACT_RULES: tuple[BuildArtifactRule, ...] = (
    BuildArtifactRule(dir_name="target", marker_file="Cargo.toml", kind=CandidateKind.RUST_TARGET, max_depth=2),
    BuildArtifactRule(dir_name=".next", marker_file="package.json", kind=CandidateKind.NEXT_CACHE, max_depth=2),
    BuildArtifactRule(dir_name=".pytest_cache", marker_file="", kind=CandidateKind.PYTEST_CACHE, max_depth=1),
)

DEFAULT_CONFIG_TEMPLATE = """# file-sweep configuration (~/.config/file-sweep/config.toml)

# Directories scanned for Git repositories, linked worktrees, and rebuildable build caches.
roots = ["~/src"]

# Inactivity cutoff in hours for landed worktrees, empty orphans, and rebuildable caches.
idle_hours = 24.0

# Directories whose symlinks protect target checkouts from deletion.
live_link_dirs = ["~/.local/bin", "~/.config/systemd/user"]

# Built-in providers (opt-in for Docker and agent sessions).
prune_build_artifacts = true
prune_merged_branches = true
prune_docker = false
docker_idle_hours = 168.0
prune_docker_images = false
docker_images_days = 7.0
prune_docker_volumes = false
prune_agent_sessions = false
session_roots = []
session_days = 14.0

# Stale top-level entries in tmp_root owned by you and not open by any process.
# Also prunes stale children inside shared scratch containers and tightens age under tmpfs byte/inode pressure.
prune_tmp = true
tmp_root = "/tmp"
tmp_extra_roots = []
tmp_age_hours = 24.0
tmp_protected_names = []
tmp_inner_prune_globs = ["NuGetScratch*/lock", "pytest-of-*"]
tmp_warn_pct = 60.0
tmp_critical_pct = 80.0
tmp_target_pct = 50.0
tmp_elevated_age_hours = 4.0
tmp_critical_age_hours = 0.5

# Optional free-space floor in GiB; skip `clean` when free space >= min_free_gib.
# min_free_gib = 200.0
# Optional low-space alert floor in GiB; fail loudly if free space stays below this after `clean`.
# alert_free_gib = 100.0

# Optional override for ledger, inventory cache, and default HTML report directory.
# state_dir = "~/.local/state/file-sweep"

# Max worker threads for parallel repository scanning (1..32).
workers = 8

# Optional cache dump and local Microsandbox base snapshot retention.
cache_dump_roots = []
cache_dump_days = 10
snapshot_groups = []
snapshot_days = 10
# snapshot_base_dir = "~/.microsandbox/snapshots"

# Optional protected report retention (keeps pinned, saved, vault-linked, and git-tracked reports).
report_retention_roots = []
report_retention_days = 30
report_vault_roots = []
# report_pins_path = "~/.local/share/reports/pinned-reports.json"
# report_pins_url = "http://127.0.0.1:8080/api/reports/pins"
# report_saved_path = "~/.local/share/reports/saved-reports.json"
# report_saved_url = "http://127.0.0.1:8080/api/reports/saved"

# Optional fail-closed live-state retention (orphaned workspace state, aged job artifacts, unreferenced mods).
# workspace_state_root = "~/.local/share/workspaces"
# workspace_state_grace_hours = 24.0
# workspace_live_cmd = ["workspace-cli", "ls"]
# workspace_terminals_cmd = ["term-cli", "ls", "--json"]
# job_artifacts_root = "~/.local/state/jobs/artifacts"
# job_artifacts_days = 7.0
# job_state_db = "~/.local/state/jobs/jobs.db"
# mods_root = "~/.config/app/mods"
# layouts_root = "~/.config/app/layouts"
# legacy_mod_prefixes = ["art-", "toast-edited"]
# Idle job caches: remove a child of a root (or a leaked `<child>/runs/*` worktree) when nothing in it
# changed for job_cache_idle_hours and no process uses it.
# job_cache_roots = ["~/.cache/fleet-git"]
# job_cache_idle_hours = 48.0
# Idle scratch roots: remove a direct child of a root when nothing in it changed for `days` and no process uses it.
# Hidden names, `keep` globs, agent session roots, and other rules' roots stay. A root outside the cache must set
# `markers`; there, only children with a valid CACHEDIR.TAG or pyvenv.cfg (rebuildable caches and venvs) qualify.
# [[scratch_roots]]
# path = "~/.cache"
# days = 10.0
# keep = ["huggingface", "ms-playwright", "pip", "uv"]
# [[scratch_roots]]
# path = "~/.local/share"
# days = 10.0
# markers = ["CACHEDIR.TAG", "pyvenv.cfg"]

# Optional external cleanup hooks (run only on unscoped `file-sweep clean`).
# external_hooks = [
#   { name = "example", command = ["my-cleaner", "--apply"], dry_run_command = ["my-cleaner", "--dry-run"] }
# ]
external_hooks = []
"""


@dataclass(frozen=True)
class ExternalHook:
    name: str
    command: tuple[str, ...]
    dry_run_command: tuple[str, ...] = ()


@dataclass(frozen=True)
class WorktreePolicy:
    idle_hours: float = 24.0
    prune_build_artifacts: bool = True
    prune_merged_branches: bool = True
    artifact_rules: tuple[BuildArtifactRule, ...] = DEFAULT_BUILD_ARTIFACT_RULES


@dataclass(frozen=True)
class DockerPolicy:
    resources: frozenset[DockerResourceKind] = frozenset()
    build_cache_idle_hours: float = 168.0
    images_days: float = 7.0
    min_reclaimable_bytes: int = 100 * 1024 * 1024

    @property
    def enabled(self) -> bool:
        return bool(self.resources)


@dataclass(frozen=True)
class SessionPolicy:
    enabled: bool = False
    roots: tuple[Path, ...] = ()
    days: float = 14.0


DEFAULT_TMP_INNER_PRUNE_GLOBS: tuple[str, ...] = ("NuGetScratch*/lock", "pytest-of-*")


@dataclass(frozen=True)
class TmpPressurePolicy:
    warn_pct: float = 60.0
    critical_pct: float = 80.0
    target_pct: float = 50.0
    elevated_age_hours: float = 4.0
    critical_age_hours: float = 0.5


@dataclass(frozen=True)
class TmpPolicy:
    enabled: bool = True
    root: Path = Path("/tmp")
    extra_roots: tuple[Path, ...] = ()
    age_hours: float = 24.0
    extra_protected_names: tuple[str, ...] = ()
    inner_prune_globs: tuple[str, ...] = DEFAULT_TMP_INNER_PRUNE_GLOBS
    pressure: TmpPressurePolicy = field(default_factory=TmpPressurePolicy)

    def all_roots(self) -> tuple[Path, ...]:
        return (self.root, *self.extra_roots)


@dataclass(frozen=True)
class CacheRetentionPolicy:
    dump_roots: tuple[Path, ...] = ()
    dump_days: float = 10.0
    snapshot_groups: tuple[str, ...] = ()
    snapshot_days: float = 10.0
    snapshot_base_dir: Path | None = None

    def snapshot_base_root(self, *, home: Path) -> Path:
        return self.snapshot_base_dir or (home / ".microsandbox" / "snapshots")

    def snapshot_root_for(self, group: str, *, home: Path) -> Path:
        return self.snapshot_base_root(home=home) / group

    def allowed_snapshot_roots(self, *, home: Path) -> tuple[Path, ...]:
        base = self.snapshot_base_root(home=home)
        roots: list[Path] = []
        for pattern in self.snapshot_groups:
            if any(ch in pattern for ch in "*?["):
                roots.append(base)
            else:
                roots.append(base / pattern)
        return tuple(dict.fromkeys(roots))


@dataclass(frozen=True)
class ReportRetentionPolicy:
    roots: tuple[Path, ...] = ()
    days: float = 30.0
    vault_roots: tuple[Path, ...] = ()
    pins_path: Path | None = None
    pins_url: str | None = None
    saved_path: Path | None = None
    saved_url: str | None = None


DEFAULT_LEGACY_MOD_PREFIXES: tuple[str, ...] = ("art-", "toast-edited")

CACHEDIR_TAG = "CACHEDIR.TAG"
CACHEDIR_TAG_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"
PYVENV_CFG = "pyvenv.cfg"
REBUILD_MARKERS: tuple[str, ...] = (CACHEDIR_TAG, PYVENV_CFG)
LEGACY_SCRATCH_KEYS: tuple[str, ...] = ("cache_scratch_roots", "cache_scratch_days", "cache_scratch_keep")


@dataclass(frozen=True)
class ScratchRootPolicy:
    """One idle-scratch root. Empty `markers` means any child qualifies (allowed only inside the cache)."""

    path: Path
    days: float = 10.0
    keep: tuple[str, ...] = ()
    markers: tuple[str, ...] = ()


@dataclass(frozen=True)
class LiveRetentionPolicy:
    workspace_state_root: Path | None = None
    workspace_state_grace_hours: float = 24.0
    workspace_live_cmd: tuple[str, ...] = ()
    workspace_terminals_cmd: tuple[str, ...] = ()
    job_artifacts_root: Path | None = None
    job_artifacts_days: float = 7.0
    job_state_db: Path | None = None
    mods_root: Path | None = None
    layouts_root: Path | None = None
    legacy_mod_prefixes: tuple[str, ...] = DEFAULT_LEGACY_MOD_PREFIXES
    job_cache_roots: tuple[Path, ...] = ()
    job_cache_idle_hours: float = 48.0
    scratch_roots: tuple[ScratchRootPolicy, ...] = ()
    # Agent transcript roots. Scratch rules never remove them; only the opt-in session rule may.
    agent_session_roots: tuple[Path, ...] = ()

    @property
    def enabled(self) -> bool:
        return bool(self.job_cache_roots or self.scratch_roots) or any(
            p is not None for p in (self.workspace_state_root, self.job_artifacts_root, self.mods_root)
        )

    def scratch_paths(self) -> tuple[Path, ...]:
        return tuple(s.path for s in self.scratch_roots)

    def allowed_roots(self) -> tuple[Path, ...]:
        roots = [p for p in (self.workspace_state_root, self.job_artifacts_root, self.mods_root) if p is not None]
        return tuple(dict.fromkeys([*roots, *self.job_cache_roots, *self.scratch_paths()]))


@dataclass(frozen=True)
class SweepConfig:
    roots: tuple[Path, ...] = ()
    live_link_dirs: tuple[Path, ...] = ()
    worktree: WorktreePolicy = field(default_factory=WorktreePolicy)
    docker: DockerPolicy = field(default_factory=DockerPolicy)
    sessions: SessionPolicy = field(default_factory=SessionPolicy)
    tmp: TmpPolicy = field(default_factory=TmpPolicy)
    cache_retention: CacheRetentionPolicy = field(default_factory=CacheRetentionPolicy)
    report_retention: ReportRetentionPolicy = field(default_factory=ReportRetentionPolicy)
    live_retention: LiveRetentionPolicy = field(default_factory=LiveRetentionPolicy)
    min_free_gib: float | None = None
    alert_free_gib: float | None = None
    workers: int = 8
    external_hooks: tuple[ExternalHook, ...] = ()
    site_module: Path | None = None
    state_dir: Path = Path(".local/state/file-sweep")

    def all_allowed_roots(self, *, home: Path) -> tuple[Path, ...]:
        return (
            *self.roots,
            *self.sessions.roots,
            *self.cache_retention.dump_roots,
            *self.report_retention.roots,
            *self.live_retention.allowed_roots(),
            *self.cache_retention.allowed_snapshot_roots(home=home),
        )


def expand_lexical_path(raw: str, *, home: Path, cwd: Path | None = None) -> Path:
    """Expand leading '~' and normalize lexically WITHOUT resolving symlinks."""
    if raw == "~":
        expanded = str(home)
    elif raw.startswith("~/"):
        expanded = str(home / raw[2:])
    elif raw.startswith("/"):
        expanded = raw
    else:
        base = cwd if cwd is not None else home
        expanded = str(base / raw)
    return Path(posixpath.normpath(expanded))


def _expand_lexical_paths(items: list[str], *, home: Path, cwd: Path | None = None) -> tuple[Path, ...]:
    return tuple(dict.fromkeys(expand_lexical_path(p, home=home, cwd=cwd) for p in items))


def _require_string_list(raw: dict[str, Any], key: str, *, error_msg: str) -> list[str]:
    val = raw.get(key, [])
    if not isinstance(val, list) or any(not isinstance(item, str) or not item for item in val):
        raise ValueError(error_msg)
    return val


def _require_bool(raw: dict[str, Any], key: str, default: bool) -> bool:
    if key not in raw:
        return default
    val = raw[key]
    if not isinstance(val, bool):
        raise ValueError(f"{key} must be a boolean")
    return val


def age_cutoff(name: str, value: float | int | str, *, floor: float = 0.0) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a number, not a boolean")
    hours_or_days = float(value)
    if not math.isfinite(hours_or_days) or hours_or_days < 0:
        raise ValueError(f"{name} must be finite and nonnegative")
    return max(floor, hours_or_days)


def _percent(name: str, value: float | int | str, *, lo: float = 0.0, hi: float = 100.0) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a number, not a boolean")
    pct = float(value)
    if not math.isfinite(pct) or pct < lo or pct > hi:
        raise ValueError(f"{name} must be finite and between {lo:g} and {hi:g}")
    return pct


def _parse_tmp_inner_prune_globs(raw: dict[str, Any]) -> tuple[str, ...]:
    if "tmp_inner_prune_globs" not in raw:
        return DEFAULT_TMP_INNER_PRUNE_GLOBS
    items = _require_string_list(
        raw,
        "tmp_inner_prune_globs",
        error_msg="tmp_inner_prune_globs must be an array of relative glob patterns",
    )
    cleaned: list[str] = []
    for item in items:
        stripped = item.strip("/")
        parts = stripped.split("/") if stripped else []
        if not parts or item.startswith("/") or "\\" in item or any(p in ("", ".", "..") for p in parts):
            raise ValueError(f"tmp_inner_prune_globs entry must be a safe relative glob: {item!r}")
        cleaned.append("/".join(parts))
    return tuple(dict.fromkeys(cleaned))


def _parse_tmp_pressure(raw: dict[str, Any]) -> TmpPressurePolicy:
    warn_pct = _percent("tmp_warn_pct", raw.get("tmp_warn_pct", 60.0), lo=1.0, hi=100.0)
    critical_pct = _percent("tmp_critical_pct", raw.get("tmp_critical_pct", 80.0), lo=warn_pct, hi=100.0)
    target_pct = _percent("tmp_target_pct", raw.get("tmp_target_pct", 50.0), lo=0.0, hi=warn_pct)
    elevated_age_hours = age_cutoff("tmp_elevated_age_hours", raw.get("tmp_elevated_age_hours", 4.0), floor=0.0)
    critical_age_hours = age_cutoff("tmp_critical_age_hours", raw.get("tmp_critical_age_hours", 0.5), floor=0.0)
    if critical_age_hours > elevated_age_hours:
        raise ValueError("tmp_critical_age_hours must be <= tmp_elevated_age_hours")
    return TmpPressurePolicy(
        warn_pct=warn_pct,
        critical_pct=critical_pct,
        target_pct=target_pct,
        elevated_age_hours=elevated_age_hours,
        critical_age_hours=critical_age_hours,
    )


def _parse_artifact_rules(raw_rules: Any) -> tuple[BuildArtifactRule, ...]:
    if raw_rules is None:
        return DEFAULT_BUILD_ARTIFACT_RULES
    if not isinstance(raw_rules, list):
        raise ValueError("build_artifact_rules must be an array of tables")
    parsed: list[BuildArtifactRule] = []
    for entry in raw_rules:
        if not isinstance(entry, dict) or not isinstance(entry.get("dir_name"), str) or not entry["dir_name"]:
            raise ValueError("each build_artifact_rules entry requires a non-empty dir_name")
        dir_name = entry["dir_name"]
        if "/" in dir_name or "\\" in dir_name or dir_name in (".", "..", ".git", ".worktrees", ".land"):
            raise ValueError(f"build_artifact_rules.dir_name must be a safe single directory name: {dir_name!r}")
        marker_file = str(entry.get("marker_file", ""))
        raw_kind = str(entry.get("kind", CandidateKind.CUSTOM_BUILD_ARTIFACT.value))
        try:
            kind = CandidateKind(raw_kind)
        except ValueError as exc:
            raise ValueError(f"unknown build_artifact_rules.kind: {raw_kind!r}") from exc
        if kind not in BUILD_ARTIFACT_KINDS:
            raise ValueError(f"build_artifact_rules.kind must be a build artifact kind, got {raw_kind!r}")
        depth = entry.get("max_depth", 2)
        if isinstance(depth, bool) or not isinstance(depth, int) or depth < 0 or depth > 4:
            raise ValueError("build_artifact_rules.max_depth must be an integer between 0 and 4")
        parsed.append(BuildArtifactRule(dir_name=dir_name, marker_file=marker_file, kind=kind, max_depth=depth))
    return tuple(parsed)


def _parse_scratch_roots(
    raw: dict[str, Any], *, home: Path, cwd: Path | None, cache_base: Path
) -> tuple[ScratchRootPolicy, ...]:
    legacy = [key for key in LEGACY_SCRATCH_KEYS if key in raw]
    if legacy:
        raise ValueError(
            f"{', '.join(legacy)} were replaced by [[scratch_roots]] tables with path, days, keep, and markers; see README"
        )
    tables = raw.get("scratch_roots", [])
    if not isinstance(tables, list):
        raise ValueError("scratch_roots must be an array of tables ([[scratch_roots]])")
    parsed: list[ScratchRootPolicy] = []
    for table in tables:
        if not isinstance(table, dict) or not isinstance(table.get("path"), str) or not table["path"]:
            raise ValueError("each [[scratch_roots]] entry needs a non-empty string path")
        unknown = sorted(set(table) - {"path", "days", "keep", "markers"})
        if unknown:
            raise ValueError(f"unknown [[scratch_roots]] keys: {', '.join(unknown)}")
        path = expand_lexical_path(table["path"], home=home, cwd=cwd)
        keep = tuple(_require_string_list(table, "keep", error_msg="scratch_roots.keep must be an array of name globs"))
        if any("/" in pattern for pattern in keep):
            raise ValueError("scratch_roots.keep entries match child names and must not contain '/'")
        markers = tuple(_require_string_list(table, "markers", error_msg="scratch_roots.markers must be an array of names"))
        if any(marker not in REBUILD_MARKERS for marker in markers):
            raise ValueError(f"scratch_roots.markers may only contain {', '.join(REBUILD_MARKERS)}")
        if not path.is_relative_to(cache_base) and not markers:
            raise ValueError(
                f'scratch root {path} is outside the cache; set markers = ["{CACHEDIR_TAG}", "{PYVENV_CFG}"] so only'
                " rebuildable caches and venvs qualify"
            )
        if path in (p.path for p in parsed) or path == home or home.is_relative_to(path):
            raise ValueError(f"scratch root {path} is a duplicate or contains the home directory")
        days = age_cutoff("scratch_roots.days", table.get("days", 10.0), floor=7)
        parsed.append(ScratchRootPolicy(path=path, days=days, keep=keep, markers=markers))
    return tuple(parsed)


def parse_config_dict(
    raw: dict[str, Any],
    *,
    home: Path,
    cache_base: Path,
    default_state_dir: Path,
    cwd: Path | None = None,
    root_override: Path | None = None,
    idle_hours_override: float | None = None,
) -> SweepConfig:
    """Pure config parser: expands paths lexically without resolving symlinks."""
    roots_raw = _require_string_list(raw, "roots", error_msg="roots must be an array of directory paths")
    roots = (
        (expand_lexical_path(str(root_override), home=home, cwd=cwd),)
        if root_override is not None
        else _expand_lexical_paths(roots_raw, home=home, cwd=cwd)
    )

    idle_hours_val = idle_hours_override if idle_hours_override is not None else raw.get("idle_hours", 24.0)
    idle_hours = age_cutoff("idle_hours", idle_hours_val)

    live_link_raw = raw.get("live_link_dirs", ["~/.local/bin", "~/.config/systemd/user"])
    if not isinstance(live_link_raw, list) or any(not isinstance(item, str) or not item for item in live_link_raw):
        raise ValueError("live_link_dirs must be an array of directory paths")
    live_link_dirs = _expand_lexical_paths(live_link_raw, home=home, cwd=cwd)

    hooks: list[ExternalHook] = []
    raw_hooks = raw.get("external_hooks", [])
    if not isinstance(raw_hooks, list):
        raise ValueError("external_hooks must be an array of tables")
    for entry in raw_hooks:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str) or not entry["name"]:
            raise ValueError("each external_hooks entry must be a table with a non-empty string 'name'")
        cmd = entry.get("command")
        dry_cmd = entry.get("dry_run_command", [])
        if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) and x for x in cmd):
            raise ValueError("external_hooks[].command must be a non-empty array of strings")
        if not isinstance(dry_cmd, list) or not all(isinstance(x, str) and x for x in dry_cmd):
            raise ValueError("external_hooks[].dry_run_command must be an array of strings")
        hooks.append(ExternalHook(name=entry["name"], command=tuple(cmd), dry_run_command=tuple(dry_cmd)))

    norm_cache_base = expand_lexical_path(str(cache_base), home=home, cwd=cwd)
    dump_roots_raw = _require_string_list(
        raw, "cache_dump_roots", error_msg="cache_dump_roots must be an array of cache directory paths"
    )
    cache_dump_roots = _expand_lexical_paths(dump_roots_raw, home=home, cwd=cwd)
    if any(root == norm_cache_base or not root.is_relative_to(norm_cache_base) for root in cache_dump_roots):
        raise ValueError("cache_dump_roots must be explicitly named subdirectories of the cache")

    groups_raw = _require_string_list(
        raw, "snapshot_groups", error_msg="snapshot_groups must be an array of local Microsandbox group names or globs"
    )
    if any(not GROUP_PATTERN_RE.fullmatch(group) or ".." in group for group in groups_raw):
        raise ValueError("snapshot_groups must be an array of safe local Microsandbox group names or globs")
    snapshot_groups = tuple(dict.fromkeys(groups_raw))

    snap_base_raw = raw.get("snapshot_base_dir")
    snapshot_base_dir = expand_lexical_path(str(snap_base_raw), home=home, cwd=cwd) if snap_base_raw else None

    rep_roots_raw = _require_string_list(
        raw, "report_retention_roots", error_msg="report_retention_roots must be an array of directory paths"
    )
    report_retention_roots = _expand_lexical_paths(rep_roots_raw, home=home, cwd=cwd)

    vault_roots_raw = _require_string_list(
        raw, "report_vault_roots", error_msg="report_vault_roots must be an array of directory paths"
    )
    report_vault_roots = _expand_lexical_paths(vault_roots_raw, home=home, cwd=cwd)

    pins_path_raw = raw.get("report_pins_path")
    pins_path = expand_lexical_path(str(pins_path_raw), home=home, cwd=cwd) if pins_path_raw else None

    pins_url_raw = raw.get("report_pins_url")
    pins_url = str(pins_url_raw).strip() or None if pins_url_raw is not None else None

    saved_path_raw = raw.get("report_saved_path")
    saved_path = expand_lexical_path(str(saved_path_raw), home=home, cwd=cwd) if saved_path_raw else None

    saved_url_raw = raw.get("report_saved_url")
    saved_url = str(saved_url_raw).strip() or None if saved_url_raw is not None else None

    ws_root_raw = raw.get("workspace_state_root")
    workspace_state_root = expand_lexical_path(str(ws_root_raw), home=home, cwd=cwd) if ws_root_raw else None
    ws_live_cmd = tuple(
        _require_string_list(raw, "workspace_live_cmd", error_msg="workspace_live_cmd must be an array of command arguments")
    )
    ws_terms_cmd = tuple(
        _require_string_list(
            raw, "workspace_terminals_cmd", error_msg="workspace_terminals_cmd must be an array of command arguments"
        )
    )
    job_art_raw = raw.get("job_artifacts_root")
    job_artifacts_root = expand_lexical_path(str(job_art_raw), home=home, cwd=cwd) if job_art_raw else None
    job_db_raw = raw.get("job_state_db")
    job_state_db = expand_lexical_path(str(job_db_raw), home=home, cwd=cwd) if job_db_raw else None
    mods_root_raw = raw.get("mods_root")
    mods_root = expand_lexical_path(str(mods_root_raw), home=home, cwd=cwd) if mods_root_raw else None
    layouts_root_raw = raw.get("layouts_root")
    layouts_root = expand_lexical_path(str(layouts_root_raw), home=home, cwd=cwd) if layouts_root_raw else None
    job_cache_roots = tuple(
        expand_lexical_path(r, home=home, cwd=cwd)
        for r in _require_string_list(raw, "job_cache_roots", error_msg="job_cache_roots must be an array of directory paths")
    )
    scratch_roots = _parse_scratch_roots(raw, home=home, cwd=cwd, cache_base=norm_cache_base)
    legacy_mod_prefixes = (
        tuple(
            _require_string_list(
                raw, "legacy_mod_prefixes", error_msg="legacy_mod_prefixes must be an array of non-empty strings"
            )
        )
        if "legacy_mod_prefixes" in raw
        else DEFAULT_LEGACY_MOD_PREFIXES
    )

    session_roots_raw = _require_string_list(
        raw, "session_roots", error_msg="session_roots must be an array of directory paths"
    )
    session_roots = _expand_lexical_paths(session_roots_raw, home=home, cwd=cwd)

    tmp_protected_raw = _require_string_list(
        raw, "tmp_protected_names", error_msg="tmp_protected_names must be an array of glob patterns"
    )

    min_free_raw = raw.get("min_free_gib")
    min_free_gib = age_cutoff("min_free_gib", min_free_raw) if min_free_raw is not None else None
    alert_free_raw = raw.get("alert_free_gib")
    alert_free_gib = age_cutoff("alert_free_gib", alert_free_raw) if alert_free_raw is not None else None
    if min_free_gib is not None and alert_free_gib is not None and alert_free_gib > min_free_gib:
        raise ValueError("alert_free_gib must be <= min_free_gib")

    site_module_raw = raw.get("site_module")
    site_module = expand_lexical_path(str(site_module_raw), home=home, cwd=cwd) if site_module_raw else None

    state_dir_raw = raw.get("state_dir")
    state_dir = expand_lexical_path(str(state_dir_raw), home=home, cwd=cwd) if state_dir_raw else default_state_dir

    tmp_root_raw = raw.get("tmp_root", "/tmp")
    if not isinstance(tmp_root_raw, str) or not tmp_root_raw:
        raise ValueError("tmp_root must be a non-empty path string")
    tmp_root = expand_lexical_path(tmp_root_raw, home=home, cwd=cwd)

    tmp_extra_raw = _require_string_list(
        raw, "tmp_extra_roots", error_msg="tmp_extra_roots must be an array of directory paths"
    )
    tmp_extra_expanded = _expand_lexical_paths(tmp_extra_raw, home=home, cwd=cwd)
    for extra_root in tmp_extra_expanded:
        if extra_root == home or home.is_relative_to(extra_root):
            raise ValueError(f"tmp_extra_roots entry {extra_root} must not be or contain the home directory")
    tmp_extra_roots = tuple(p for p in tmp_extra_expanded if p != tmp_root)

    workers_raw = raw.get("workers", 8)
    if isinstance(workers_raw, bool) or not isinstance(workers_raw, int):
        raise ValueError("workers must be an integer")

    docker_resources: set[DockerResourceKind] = set()
    if _require_bool(raw, "prune_docker", False):
        docker_resources.add(DockerResourceKind.BUILD_CACHE)
    if _require_bool(raw, "prune_docker_images", False):
        docker_resources.add(DockerResourceKind.UNUSED_IMAGES)
    if _require_bool(raw, "prune_docker_volumes", False):
        docker_resources.add(DockerResourceKind.UNUSED_VOLUMES)
    docker_idle_hours = age_cutoff("docker_idle_hours", raw.get("docker_idle_hours", 168.0), floor=1)
    docker_images_days = age_cutoff("docker_images_days", raw.get("docker_images_days", 7.0), floor=1)

    return SweepConfig(
        roots=roots,
        live_link_dirs=live_link_dirs,
        worktree=WorktreePolicy(
            idle_hours=idle_hours,
            prune_build_artifacts=_require_bool(raw, "prune_build_artifacts", True),
            prune_merged_branches=_require_bool(raw, "prune_merged_branches", True),
            artifact_rules=_parse_artifact_rules(raw.get("build_artifact_rules")),
        ),
        docker=DockerPolicy(
            resources=frozenset(docker_resources),
            build_cache_idle_hours=docker_idle_hours,
            images_days=docker_images_days,
        ),
        sessions=SessionPolicy(
            enabled=_require_bool(raw, "prune_agent_sessions", False),
            roots=session_roots,
            days=age_cutoff("session_days", raw.get("session_days", 14.0), floor=1),
        ),
        tmp=TmpPolicy(
            enabled=_require_bool(raw, "prune_tmp", True),
            root=tmp_root,
            extra_roots=tmp_extra_roots,
            age_hours=age_cutoff("tmp_age_hours", raw.get("tmp_age_hours", 24.0), floor=1),
            extra_protected_names=tuple(tmp_protected_raw),
            inner_prune_globs=_parse_tmp_inner_prune_globs(raw),
            pressure=_parse_tmp_pressure(raw),
        ),
        cache_retention=CacheRetentionPolicy(
            dump_roots=cache_dump_roots,
            dump_days=age_cutoff("cache_dump_days", raw.get("cache_dump_days", 10), floor=1),
            snapshot_groups=snapshot_groups,
            snapshot_days=age_cutoff("snapshot_days", raw.get("snapshot_days", 10), floor=10),
            snapshot_base_dir=snapshot_base_dir,
        ),
        report_retention=ReportRetentionPolicy(
            roots=report_retention_roots,
            days=age_cutoff("report_retention_days", raw.get("report_retention_days", 30.0), floor=1),
            vault_roots=report_vault_roots,
            pins_path=pins_path,
            pins_url=pins_url,
            saved_path=saved_path,
            saved_url=saved_url,
        ),
        live_retention=LiveRetentionPolicy(
            workspace_state_root=workspace_state_root,
            workspace_state_grace_hours=age_cutoff(
                "workspace_state_grace_hours", raw.get("workspace_state_grace_hours", 24.0), floor=1
            ),
            workspace_live_cmd=ws_live_cmd,
            workspace_terminals_cmd=ws_terms_cmd,
            job_artifacts_root=job_artifacts_root,
            job_artifacts_days=age_cutoff("job_artifacts_days", raw.get("job_artifacts_days", 7.0), floor=1),
            job_state_db=job_state_db,
            mods_root=mods_root,
            layouts_root=layouts_root,
            legacy_mod_prefixes=legacy_mod_prefixes,
            job_cache_roots=job_cache_roots,
            job_cache_idle_hours=age_cutoff("job_cache_idle_hours", raw.get("job_cache_idle_hours", 48.0), floor=1),
            scratch_roots=scratch_roots,
            agent_session_roots=session_roots,
        ),
        min_free_gib=min_free_gib,
        alert_free_gib=alert_free_gib,
        workers=max(1, min(32, workers_raw)),
        external_hooks=tuple(hooks),
        site_module=site_module,
        state_dir=state_dir,
    )
