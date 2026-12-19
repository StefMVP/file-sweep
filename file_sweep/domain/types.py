"""Explicit domain types, state enums, and tagged candidate variants for file-sweep."""

from __future__ import annotations

import stat as stat_mod
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from pathlib import Path
from typing import Any, assert_never


class MeasureSource(StrEnum):
    BTRFS = "btrfs"
    DU = "du"
    DOCKER = "docker"
    STAT = "stat"
    NONE = "none"


class ProviderKind(StrEnum):
    WORKTREES = "worktrees"
    BUILD_ARTIFACTS = "build_artifacts"
    BRANCHES = "branches"
    DOCKER = "docker"
    AGENT_SESSIONS = "agent_sessions"
    RETENTION = "retention"
    REPORT_RETENTION = "report_retention"
    LIVE_RETENTION = "live_retention"
    TMP = "tmp"


class CandidateKind(StrEnum):
    WORKTREE_MERGED = "worktree_merged"
    WORKTREE_ORPHAN = "worktree_orphan"
    RUST_TARGET = "rust_target"
    NEXT_CACHE = "next_cache"
    PYTEST_CACHE = "pytest_cache"
    CUSTOM_BUILD_ARTIFACT = "custom_build_artifact"
    BRANCH_MERGED = "branch_merged"
    DOCKER_BUILD_CACHE = "docker_build_cache"
    DOCKER_UNUSED_IMAGES = "docker_unused_images"
    DOCKER_UNUSED_VOLUMES = "docker_unused_volumes"
    SESSION_LOG = "session_log"
    CACHE_DUMP = "cache_dump"
    EXPIRED_SNAPSHOT = "expired_snapshot"
    EXPIRED_REPORT = "expired_report"
    WORKSPACE_STATE_ORPHAN = "workspace_state_orphan"
    JOB_ARTIFACT_AGED = "job_artifact_aged"
    LEGACY_MOD_UNREFERENCED = "legacy_mod_unreferenced"
    JOB_CACHE_IDLE = "job_cache_idle"
    CACHE_SCRATCH_IDLE = "cache_scratch_idle"
    TMP_STALE = "tmp_stale"


BUILD_ARTIFACT_KINDS: frozenset[CandidateKind] = frozenset(
    {
        CandidateKind.RUST_TARGET,
        CandidateKind.NEXT_CACHE,
        CandidateKind.PYTEST_CACHE,
        CandidateKind.CUSTOM_BUILD_ARTIFACT,
    }
)


class ActionOutcome(StrEnum):
    WOULD_DELETE = "would_delete"
    DELETED = "deleted"
    KEPT = "kept"
    SKIPPED = "skipped"
    ERROR = "error"


class SafetyVerdict(StrEnum):
    SAFE = "ok"
    OUTSIDE_ROOTS = "outside configured roots"
    IS_SYMLINK = "path or parent contains a symlink"
    LIVE_LINK_TARGET = "targeted by live symlink in bin/systemd"
    NESTED_MOUNT = "contains mounted filesystem"
    IN_USE = "in use by an active process"


class WorktreeDecision(StrEnum):
    ELIGIBLE = "eligible"
    DIRTY = "dirty"
    UNPUSHED = "unpushed"
    LANDED_WITH_IGNORED = "landed_with_ignored"


class TmpKeepReason(StrEnum):
    OTHER_OWNER = "other owner"
    PROTECTED_NAME = "protected name"
    MOUNT_POINT = "mount point"
    SOCKET = "socket"
    IN_USE = "in use"
    RECENT = "recent"
    CROSSES_FILESYSTEM = "crosses filesystem"
    UNREADABLE = "unreadable"
    CHANGED_DURING_SWEEP = "changed during sweep"
    PRESSURE_TARGET_MET = "pressure target met"


class TmpPressureLevel(StrEnum):
    UNKNOWN = "unknown"
    NORMAL = "normal"
    ELEVATED = "elevated"
    CRITICAL = "critical"


class TmpPressureDriver(StrEnum):
    NONE = "none"
    BYTES = "bytes"
    INODES = "inodes"
    BOTH = "both"


class ProtectionReason(StrEnum):
    GIT_TRACKED = "git-tracked"
    PINNED = "pinned report"
    SAVED = "saved report"
    REFERENCED_IN_VAULT = "referenced in notes"
    PROTECTED_SIBLING = "sibling of protected report"


class ReportProtectionKind(StrEnum):
    PIN = "pins"
    SAVED = "saved"


class LiveStateStatus(StrEnum):
    AVAILABLE = "available"
    UNREACHABLE = "unreachable"


class DockerResourceKind(StrEnum):
    BUILD_CACHE = "build_cache"
    UNUSED_IMAGES = "unused_images"
    UNUSED_VOLUMES = "unused_volumes"


class SnapshotAvailability(StrEnum):
    READY = "ready"
    OTHER = "other"

    @classmethod
    def parse(cls, raw: object) -> SnapshotAvailability:
        return cls.READY if str(raw) == cls.READY.value else cls.OTHER


class SnapshotLocality(StrEnum):
    EMBEDDED = "embedded"
    OTHER = "other"

    @classmethod
    def parse(cls, raw: object) -> SnapshotLocality:
        return cls.EMBEDDED if str(raw) == cls.EMBEDDED.value else cls.OTHER


class SnapshotScope(StrEnum):
    DISK = "disk"
    OTHER = "other"

    @classmethod
    def parse(cls, raw: object) -> SnapshotScope:
        return cls.DISK if str(raw) == cls.DISK.value else cls.OTHER


class SnapshotFormat(StrEnum):
    RAW = "raw"
    OTHER = "other"

    @classmethod
    def parse(cls, raw: object) -> SnapshotFormat:
        return cls.RAW if str(raw) == cls.RAW.value else cls.OTHER


class LiveRetentionRuleKind(StrEnum):
    ORPHANED_WORKSPACE_STATE = "orphaned_workspace_state"
    AGED_JOB_ARTIFACT = "aged_job_artifact"
    UNREFERENCED_MOD = "unreferenced_mod"
    IDLE_JOB_CACHE = "idle_job_cache"
    IDLE_CACHE_SCRATCH = "idle_cache_scratch"


class LiveRetentionKeepReason(StrEnum):
    LIVE_WORKSPACE = "live workspace"
    WORKSPACE_STATE_UNREACHABLE = "live workspace state unreachable (fail-closed)"
    WITHIN_GRACE_PERIOD = "within grace period"
    ACTIVE_JOB = "active job"
    JOB_DB_UNREACHABLE = "job state DB unreachable (fail-closed)"
    REFERENCED_IN_LAYOUT = "referenced in layout JSON"
    LAYOUT_UNREADABLE = "layout JSON unreadable (fail-closed)"
    UNSAFE_PATH = "blocked by safety guard"
    KEEP_LIST = "on the keep list"
    HIDDEN_NAME = "hidden name"
    OWNED_BY_OTHER_RULE = "owned by another rule"
    AGENT_SESSIONS = "agent sessions (kept by policy)"
    NO_REBUILD_MARKER = "no rebuild marker"


class ChildState(StrEnum):
    """Outcome of one direct child in `file-sweep children`."""

    REMOVE = "remove"
    KEEP = "keep"
    NO_RULE = "no rule"


class RunMode(StrEnum):
    CLEAN = "clean"
    DRY_RUN = "dry_run"
    TMP_CLEAN = "tmp_clean"
    TMP_DRY_RUN = "tmp_dry_run"
    REPORTS_CLEAN = "reports_clean"
    REPORTS_DRY_RUN = "reports_dry_run"


class CleanupTier(IntEnum):
    CERTAIN = 1
    PRETTY_SURE = 2
    POSSIBLE = 3
    NEEDS_INVESTIGATION = 4

    @property
    def title(self) -> str:
        return {
            CleanupTier.CERTAIN: "Certain",
            CleanupTier.PRETTY_SURE: "Pretty sure",
            CleanupTier.POSSIBLE: "Possible",
            CleanupTier.NEEDS_INVESTIGATION: "Needs investigation",
        }[self]


class HookStatus(StrEnum):
    OK = "ok"
    FAILED = "failed"
    SKIPPED_DRY_RUN = "skipped_dry_run"
    ERROR = "error"


class PinStoreError(RuntimeError):
    """Raised when a configured pin source cannot be read or parsed."""


@dataclass(frozen=True)
class ByteMeasure:
    apparent_bytes: int
    exclusive_bytes: int
    source: MeasureSource

    @property
    def display_bytes(self) -> int:
        return self.exclusive_bytes if self.source is MeasureSource.BTRFS else self.apparent_bytes


@dataclass(frozen=True)
class SafetyCheck:
    verdict: SafetyVerdict

    @property
    def is_safe(self) -> bool:
        return self.verdict is SafetyVerdict.SAFE

    @property
    def reason(self) -> str:
        return self.verdict.value


@dataclass(frozen=True)
class FileStat:
    mode: int
    uid: int
    size: int
    blocks: int
    dev: int
    ino: int
    nlink: int
    atime: float
    mtime: float
    ctime: float
    mtime_ns: int
    ctime_ns: int

    @property
    def is_dir(self) -> bool:
        return stat_mod.S_ISDIR(self.mode)

    @property
    def is_reg(self) -> bool:
        return stat_mod.S_ISREG(self.mode)

    @property
    def is_symlink(self) -> bool:
        return stat_mod.S_ISLNK(self.mode)

    @property
    def is_socket(self) -> bool:
        return stat_mod.S_ISSOCK(self.mode)


@dataclass(frozen=True)
class FilesystemUsage:
    total_bytes: int
    avail_bytes: int
    total_inodes: int
    avail_inodes: int
    fstype: str = ""

    @property
    def used_bytes(self) -> int:
        return max(0, self.total_bytes - self.avail_bytes)

    @property
    def used_inodes(self) -> int:
        return max(0, self.total_inodes - self.avail_inodes)

    @property
    def bytes_used_pct(self) -> float:
        if self.total_bytes <= 0:
            return 0.0
        return round(min(100.0, max(0.0, 100.0 * self.used_bytes / self.total_bytes)), 1)

    @property
    def inodes_used_pct(self) -> float:
        if self.total_inodes <= 0:
            return 0.0
        return round(min(100.0, max(0.0, 100.0 * self.used_inodes / self.total_inodes)), 1)

    @property
    def is_tmpfs(self) -> bool:
        return self.fstype == "tmpfs"


@dataclass(frozen=True)
class TmpPressureSnapshot:
    level: TmpPressureLevel
    driver: TmpPressureDriver
    fstype: str
    total_bytes: int
    avail_bytes: int
    bytes_used_pct: float
    total_inodes: int
    avail_inodes: int
    inodes_used_pct: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "driver": self.driver.value,
            "fstype": self.fstype,
            "total_bytes": self.total_bytes,
            "avail_bytes": self.avail_bytes,
            "bytes_used_pct": self.bytes_used_pct,
            "total_inodes": self.total_inodes,
            "avail_inodes": self.avail_inodes,
            "inodes_used_pct": self.inodes_used_pct,
        }


@dataclass(frozen=True)
class WorktreeRecord:
    path: Path
    head: str
    branch: str = ""
    locked: bool = False


@dataclass(frozen=True)
class BranchRecord:
    name: str
    upstream: str
    track_short: str
    head: str
    merged_into_head: bool


@dataclass(frozen=True)
class DockerCacheSummary:
    reclaimable_bytes: int
    reason: str
    root_path: Path
    age_filtered: bool


@dataclass(frozen=True)
class SnapshotRecord:
    group: str
    snapshot_id: str
    artifact_path: Path
    digest: str
    descriptor_digest: str
    parent_digest: str
    created_at: float
    availability: SnapshotAvailability
    locality: SnapshotLocality
    scope: SnapshotScope
    fmt: SnapshotFormat


@dataclass(frozen=True)
class SnapshotUsage:
    status: LiveStateStatus
    referenced_snapshot_ids: frozenset[str] = frozenset()
    error: str = ""


@dataclass(frozen=True)
class PinSnapshot:
    ids: frozenset[str] = frozenset()
    paths: frozenset[Path] = frozenset()
    saved_ids: frozenset[str] = frozenset()
    saved_paths: frozenset[Path] = frozenset()

    def merge(self, other: PinSnapshot) -> PinSnapshot:
        return PinSnapshot(
            ids=self.ids | other.ids,
            paths=self.paths | other.paths,
            saved_ids=self.saved_ids | other.saved_ids,
            saved_paths=self.saved_paths | other.saved_paths,
        )


@dataclass(frozen=True)
class WorkspaceLiveState:
    status: LiveStateStatus
    live_space_ids: frozenset[str] = frozenset()
    live_terminal_cwds: frozenset[Path] = frozenset()
    error: str = ""


@dataclass(frozen=True)
class JobLiveState:
    status: LiveStateStatus
    active_job_ids: frozenset[str] = frozenset()
    error: str = ""


@dataclass(frozen=True)
class HookOutcome:
    name: str
    status: HookStatus
    returncode: int = 0
    output: str = ""

    def to_dict(self) -> dict[str, Any]:
        if self.status is HookStatus.SKIPPED_DRY_RUN:
            return {"name": self.name, "status": self.status.value}
        return {
            "name": self.name,
            "returncode": self.returncode,
            "status": self.status.value,
            "output": self.output,
        }


@dataclass(frozen=True)
class WorktreeCandidate:
    path: Path
    repo: Path
    head: str
    reason: str
    age_hours: float
    bytes_measure: ByteMeasure | None = None

    @property
    def provider(self) -> ProviderKind:
        return ProviderKind.WORKTREES

    @property
    def kind(self) -> CandidateKind:
        return CandidateKind.WORKTREE_MERGED

    @property
    def branch_name(self) -> str:
        return ""


@dataclass(frozen=True)
class OrphanDirCandidate:
    path: Path
    repo: Path
    reason: str
    age_hours: float
    bytes_measure: ByteMeasure | None = None

    @property
    def provider(self) -> ProviderKind:
        return ProviderKind.WORKTREES

    @property
    def kind(self) -> CandidateKind:
        return CandidateKind.WORKTREE_ORPHAN

    @property
    def branch_name(self) -> str:
        return ""


@dataclass(frozen=True)
class BuildArtifactCandidate:
    kind: CandidateKind
    path: Path
    repo: Path
    worktree: Path
    reason: str
    age_hours: float
    bytes_measure: ByteMeasure | None = None

    @property
    def provider(self) -> ProviderKind:
        return ProviderKind.BUILD_ARTIFACTS

    @property
    def branch_name(self) -> str:
        return ""


@dataclass(frozen=True)
class MergedBranchCandidate:
    repo: Path
    branch_name: str
    head: str
    reason: str

    @property
    def provider(self) -> ProviderKind:
        return ProviderKind.BRANCHES

    @property
    def kind(self) -> CandidateKind:
        return CandidateKind.BRANCH_MERGED

    @property
    def path(self) -> Path:
        return self.repo

    @property
    def age_hours(self) -> float:
        return 0.0

    @property
    def bytes_measure(self) -> ByteMeasure | None:
        return None


@dataclass(frozen=True)
class DockerCacheCandidate:
    path: Path
    reason: str
    age_hours: float
    bytes_measure: ByteMeasure
    resource: DockerResourceKind = DockerResourceKind.BUILD_CACHE
    age_filtered: bool = True

    @property
    def provider(self) -> ProviderKind:
        return ProviderKind.DOCKER

    @property
    def kind(self) -> CandidateKind:
        match self.resource:
            case DockerResourceKind.BUILD_CACHE:
                return CandidateKind.DOCKER_BUILD_CACHE
            case DockerResourceKind.UNUSED_IMAGES:
                return CandidateKind.DOCKER_UNUSED_IMAGES
            case DockerResourceKind.UNUSED_VOLUMES:
                return CandidateKind.DOCKER_UNUSED_VOLUMES
            case _ as unreachable:
                assert_never(unreachable)

    @property
    def branch_name(self) -> str:
        return ""


@dataclass(frozen=True)
class AgentSessionCandidate:
    path: Path
    root: Path
    reason: str
    age_hours: float
    retention_days: float
    bytes_measure: ByteMeasure | None = None

    @property
    def provider(self) -> ProviderKind:
        return ProviderKind.AGENT_SESSIONS

    @property
    def kind(self) -> CandidateKind:
        return CandidateKind.SESSION_LOG

    @property
    def branch_name(self) -> str:
        return ""


@dataclass(frozen=True)
class CacheDumpCandidate:
    path: Path
    root: Path
    reason: str
    age_hours: float
    retention_days: float
    bytes_measure: ByteMeasure | None = None

    @property
    def provider(self) -> ProviderKind:
        return ProviderKind.RETENTION

    @property
    def kind(self) -> CandidateKind:
        return CandidateKind.CACHE_DUMP

    @property
    def branch_name(self) -> str:
        return ""


@dataclass(frozen=True)
class SnapshotCandidate:
    path: Path
    group: str
    digest: str
    reason: str
    retention_days: float
    bytes_measure: ByteMeasure | None = None

    @property
    def provider(self) -> ProviderKind:
        return ProviderKind.RETENTION

    @property
    def kind(self) -> CandidateKind:
        return CandidateKind.EXPIRED_SNAPSHOT

    @property
    def age_hours(self) -> float:
        return 0.0

    @property
    def branch_name(self) -> str:
        return ""


@dataclass(frozen=True)
class ExpiredReportCandidate:
    path: Path
    root: Path
    is_dir: bool
    reason: str
    age_hours: float
    retention_days: float
    bytes_measure: ByteMeasure | None = None

    @property
    def provider(self) -> ProviderKind:
        return ProviderKind.REPORT_RETENTION

    @property
    def kind(self) -> CandidateKind:
        return CandidateKind.EXPIRED_REPORT

    @property
    def branch_name(self) -> str:
        return ""


@dataclass(frozen=True)
class LiveRetentionCandidate:
    rule_kind: LiveRetentionRuleKind
    path: Path
    root: Path
    is_dir: bool
    reason: str
    age_hours: float
    target_id: str = ""
    bytes_measure: ByteMeasure | None = None

    @property
    def provider(self) -> ProviderKind:
        return ProviderKind.LIVE_RETENTION

    @property
    def kind(self) -> CandidateKind:
        match self.rule_kind:
            case LiveRetentionRuleKind.ORPHANED_WORKSPACE_STATE:
                return CandidateKind.WORKSPACE_STATE_ORPHAN
            case LiveRetentionRuleKind.AGED_JOB_ARTIFACT:
                return CandidateKind.JOB_ARTIFACT_AGED
            case LiveRetentionRuleKind.UNREFERENCED_MOD:
                return CandidateKind.LEGACY_MOD_UNREFERENCED
            case LiveRetentionRuleKind.IDLE_JOB_CACHE:
                return CandidateKind.JOB_CACHE_IDLE
            case LiveRetentionRuleKind.IDLE_CACHE_SCRATCH:
                return CandidateKind.CACHE_SCRATCH_IDLE
            case _ as unreachable:
                assert_never(unreachable)

    @property
    def branch_name(self) -> str:
        return ""


CleanupCandidate = (
    WorktreeCandidate
    | OrphanDirCandidate
    | BuildArtifactCandidate
    | MergedBranchCandidate
    | DockerCacheCandidate
    | AgentSessionCandidate
    | CacheDumpCandidate
    | SnapshotCandidate
    | ExpiredReportCandidate
    | LiveRetentionCandidate
)


@dataclass(frozen=True)
class ExecutionRecord:
    provider: ProviderKind
    kind: CandidateKind
    path: str
    branch: str
    action: ActionOutcome
    reason: str
    apparent_bytes: int
    exclusive_bytes: int
    duration_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider.value,
            "kind": self.kind.value,
            "path": self.path,
            "branch": self.branch,
            "action": self.action.value,
            "reason": self.reason,
            "apparent_bytes": self.apparent_bytes,
            "exclusive_bytes": self.exclusive_bytes,
            "duration_ms": self.duration_ms,
        }


@dataclass
class KeptCounts:
    repos: int = 0
    dirty: int = 0
    unpushed: int = 0
    active: int = 0
    landed_with_ignored: int = 0
    cache_hits: int = 0

    def merge(self, other: KeptCounts) -> None:
        self.repos += other.repos
        self.dirty += other.dirty
        self.unpushed += other.unpushed
        self.active += other.active
        self.landed_with_ignored += other.landed_with_ignored
        self.cache_hits += other.cache_hits

    def to_dict(self) -> dict[str, int]:
        return {
            "repos": self.repos,
            "dirty": self.dirty,
            "unpushed": self.unpushed,
            "active": self.active,
            "landed_with_ignored": self.landed_with_ignored,
            "cache_hits": self.cache_hits,
        }
