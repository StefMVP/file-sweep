"""Pure CleanupEngine orchestrating discovery, scanning, TOCTOU rechecks, and execution over Ports."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import assert_never

from ..ports.protocols import (
    ClockPort,
    DockerPort,
    FilesystemPort,
    GitPort,
    LedgerPort,
    LiveStatePort,
    PinStorePort,
    ProcessPort,
    SizeMeasurePort,
    SnapshotPort,
)
from .config import BuildArtifactRule, SweepConfig
from .live_retention import PATH_TARGETED_RULES, scan_live_retention
from .retention import (
    DAY,
    DUMP_NAME_RE,
    dump_paths,
    expired_file,
    expired_snapshots,
    scan_report_retention,
)
from .safety import SafetyEvaluator
from .tmp_sweep import inspect_tree
from .types import (
    ActionOutcome,
    AgentSessionCandidate,
    BuildArtifactCandidate,
    ByteMeasure,
    CacheDumpCandidate,
    CleanupCandidate,
    DockerCacheCandidate,
    DockerResourceKind,
    ExecutionRecord,
    ExpiredReportCandidate,
    KeptCounts,
    LiveRetentionCandidate,
    MeasureSource,
    MergedBranchCandidate,
    OrphanDirCandidate,
    SnapshotCandidate,
    WorktreeCandidate,
    WorktreeDecision,
    WorktreeRecord,
)
from .worktree import LandingEvidence, classify_worktree, ignored_is_redundant

EXCLUDED_WALK_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        ".cache",
        ".worktrees",
        ".next",
        "target",
        "__pycache__",
    }
)


@dataclass(frozen=True)
class EnginePorts:
    clock: ClockPort
    fs: FilesystemPort
    proc: ProcessPort
    sizer: SizeMeasurePort
    git: GitPort
    docker: DockerPort
    snapshots: SnapshotPort
    pins: PinStorePort
    live_state: LiveStatePort


@dataclass(frozen=True)
class ScanResult:
    candidates: tuple[CleanupCandidate, ...]
    kept: KeptCounts
    errors: tuple[str, ...]


class CleanupEngine:
    """Deterministic cleanup scanner and executor operating solely through explicit ports."""

    def __init__(self, ports: EnginePorts) -> None:
        self.ports = ports

    def discover_repos(
        self,
        roots: tuple[Path, ...],
        *,
        cache: LedgerPort | None = None,
    ) -> list[Path]:
        fs = self.ports.fs
        found: set[Path] = set()
        for root in roots:
            if not fs.exists(root) or fs.is_symlink(root) or fs.resolve(root) != root:
                continue
            if self._is_git_root(root):
                found.add(fs.resolve(root))
                continue
            try:
                st = fs.stat(root)
                root_dev = st.dev
                root_mtime_ns = st.mtime_ns
            except OSError:
                continue
            if cache is not None:
                cached = cache.get_cached_repos(root, root_mtime_ns)
                if cached is not None:
                    found.update(p for p in cached if self._is_git_root(p))
                    continue
            discovered_here: list[Path] = []
            stack = [root]
            while stack:
                cur = stack.pop()
                if self._is_git_root(cur):
                    rp = fs.resolve(cur)
                    found.add(rp)
                    discovered_here.append(rp)
                    continue
                try:
                    entries = fs.scandir_entries(cur)
                except OSError:
                    continue
                for child, cst in entries:
                    if not cst.is_dir or cst.is_symlink or child.name in EXCLUDED_WALK_DIRS:
                        continue
                    if cst.dev == root_dev:
                        stack.append(child)
            if cache is not None:
                cache.put_cached_repos(root, root_mtime_ns, sorted(discovered_here))
        return sorted(found)

    def scan(
        self,
        config: SweepConfig,
        guard: SafetyEvaluator,
        *,
        home: Path,
        measure_bytes: bool = False,
        cache: LedgerPort | None = None,
        include_system_providers: bool = False,
    ) -> ScanResult:
        now = self.ports.clock.now()
        repos = self.discover_repos(config.roots, cache=cache)
        candidates: list[CleanupCandidate] = []
        kept_totals = KeptCounts()
        errors: list[str] = []

        if len(repos) <= 1 or config.workers <= 1:
            repo_results = [
                self._scan_one_repo(repo, config, guard, measure_bytes=measure_bytes, now=now, cache=cache) for repo in repos
            ]
            sys_cands: list[CleanupCandidate] = []
            sys_errs: list[str] = []
            if include_system_providers:
                d_cands, d_errs = self._scan_docker(config)
                s_cands = self._scan_agent_sessions(config, guard, now, measure_bytes=measure_bytes)
                sys_cands.extend(d_cands)
                sys_cands.extend(s_cands)
                sys_errs.extend(d_errs)
        else:
            with ThreadPoolExecutor(max_workers=config.workers) as pool:
                repo_futures = [
                    pool.submit(
                        self._scan_one_repo,
                        repo,
                        config,
                        guard,
                        measure_bytes=measure_bytes,
                        now=now,
                        cache=cache,
                    )
                    for repo in repos
                ]
                docker_fut = pool.submit(self._scan_docker, config) if include_system_providers else None
                sess_fut = (
                    pool.submit(self._scan_agent_sessions, config, guard, now, measure_bytes=measure_bytes)
                    if include_system_providers
                    else None
                )
                repo_results = [fut.result() for fut in repo_futures]
                sys_cands = []
                sys_errs = []
                if docker_fut is not None:
                    d_cands, d_errs = docker_fut.result()
                    sys_cands.extend(d_cands)
                    sys_errs.extend(d_errs)
                if sess_fut is not None:
                    sys_cands.extend(sess_fut.result())

        candidates.extend(sys_cands)
        errors.extend(sys_errs)

        if include_system_providers:
            ret_cands, ret_errs = self._scan_retention(config, guard, now, measure_bytes=measure_bytes, home=home)
            candidates.extend(ret_cands)
            errors.extend(ret_errs)

        for repo_cands, repo_kept, repo_errs in repo_results:
            candidates.extend(repo_cands)
            kept_totals.merge(repo_kept)
            errors.extend(repo_errs)

        return ScanResult(candidates=tuple(candidates), kept=kept_totals, errors=tuple(errors))

    def execute(
        self,
        cand: CleanupCandidate,
        guard: SafetyEvaluator,
        *,
        config: SweepConfig,
        home: Path,
        dry_run: bool = False,
        cache: LedgerPort | None = None,
        measure_bytes: bool = True,
    ) -> ExecutionRecord:
        started = self.ports.clock.monotonic()
        fs = self.ports.fs

        if isinstance(cand, (WorktreeCandidate, OrphanDirCandidate, BuildArtifactCandidate, MergedBranchCandidate)):
            in_scope = any(cand.repo.is_relative_to(root) for root in guard.allowed_roots)
            canonical = cand.path == fs.resolve(cand.path) and cand.repo == fs.resolve(cand.repo)
            located = (
                cand.path == cand.repo
                if isinstance(cand, MergedBranchCandidate)
                else cand.path.is_relative_to(cand.repo / ".worktrees")
            )
            if not in_scope or not canonical or not located:
                return ExecutionRecord(
                    provider=cand.provider,
                    kind=cand.kind,
                    path=str(cand.path),
                    branch=cand.branch_name,
                    action=ActionOutcome.SKIPPED,
                    reason="outside checkout scope or symlink in path",
                    apparent_bytes=0,
                    exclusive_bytes=0,
                    duration_ms=0,
                )

        measure = cand.bytes_measure or (
            ByteMeasure(0, 0, MeasureSource.NONE)
            if not measure_bytes or isinstance(cand, (MergedBranchCandidate, DockerCacheCandidate))
            else self.ports.sizer.measure(cand.path)
        )

        if dry_run:
            return ExecutionRecord(
                provider=cand.provider,
                kind=cand.kind,
                path=str(cand.path),
                branch=cand.branch_name,
                action=ActionOutcome.WOULD_DELETE,
                reason=cand.reason,
                apparent_bytes=measure.apparent_bytes,
                exclusive_bytes=measure.exclusive_bytes,
                duration_ms=int((self.ports.clock.monotonic() - started) * 1000),
            )

        # Always evaluate a fresh safety snapshot right before any filesystem mutation.
        fresh_guard = guard.fresh()
        if not isinstance(cand, (MergedBranchCandidate, DockerCacheCandidate)):
            safety = fresh_guard.check_safe_to_delete(cand.path)
            if not safety.is_safe:
                return ExecutionRecord(
                    provider=cand.provider,
                    kind=cand.kind,
                    path=str(cand.path),
                    branch=cand.branch_name,
                    action=ActionOutcome.SKIPPED,
                    reason=safety.reason,
                    apparent_bytes=0,
                    exclusive_bytes=0,
                    duration_ms=int((self.ports.clock.monotonic() - started) * 1000),
                )

        try:
            self._apply_candidate(cand, fresh_guard, config=config, home=home)
            if cache is not None:
                cache.evict_stat_cache(cand.path)
            action = ActionOutcome.DELETED
            reason = cand.reason
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
            action = ActionOutcome.ERROR
            reason = str(exc)

        return ExecutionRecord(
            provider=cand.provider,
            kind=cand.kind,
            path=str(cand.path),
            branch=cand.branch_name,
            action=action,
            reason=reason,
            apparent_bytes=measure.apparent_bytes if action is ActionOutcome.DELETED else 0,
            exclusive_bytes=measure.exclusive_bytes if action is ActionOutcome.DELETED else 0,
            duration_ms=int((self.ports.clock.monotonic() - started) * 1000),
        )

    # --- Internal helpers ---

    def _is_git_root(self, folder: Path) -> bool:
        fs = self.ports.fs
        entry = folder / ".git"
        try:
            if fs.is_dir(entry):
                return True
            if not fs.is_file(entry):
                return False
            text = fs.read_text(entry)
            first_line = text.splitlines()[0].strip() if text else ""
            if not first_line.startswith("gitdir:"):
                return False
            gd = Path(first_line.split(":", 1)[1].strip())
            if not gd.is_absolute():
                gd = fs.resolve(folder / gd)
            return fs.is_dir(gd)
        except OSError:
            return False

    def _git_index_mtime_ns(self, path: Path) -> int:
        fs = self.ports.fs
        git_entry = path / ".git"
        try:
            if fs.is_dir(git_entry):
                idx = git_entry / "index"
                return fs.stat(idx).mtime_ns if fs.exists(idx) else 0
            if fs.is_file(git_entry):
                text = fs.read_text(git_entry).strip()
                if text.startswith("gitdir:"):
                    gd = Path(text.split(":", 1)[1].strip())
                    if not gd.is_absolute():
                        gd = fs.resolve(path / gd)
                    idx = gd / "index"
                    return fs.stat(idx).mtime_ns if fs.exists(idx) else 0
        except OSError:
            pass
        return 0

    def _stat_sig(self, path: Path) -> tuple[int, int, int, int] | None:
        try:
            st = self.ports.fs.stat(path)
            return st.mtime_ns, st.ctime_ns, st.ino, self._git_index_mtime_ns(path)
        except OSError:
            return None

    def _measure_cached(
        self,
        path: Path,
        cache: LedgerPort | None,
        kept: KeptCounts,
    ) -> ByteMeasure:
        sig = self._stat_sig(path) if cache is not None else None
        if cache is not None and sig is not None:
            hit = cache.get_stat_cache(path, mtime_ns=sig[0], ctime_ns=sig[1], inode=sig[2], index_mtime_ns=sig[3])
            if hit is not None and hit["measure_source"] in ("du", "du+btrfs"):
                kept.cache_hits += 1
                source = MeasureSource.BTRFS if hit["measure_source"] == "du+btrfs" else MeasureSource.DU
                return ByteMeasure(
                    int(hit["apparent_bytes"]),
                    int(hit["exclusive_bytes"]) if source is MeasureSource.BTRFS else 0,
                    source,
                )
        bm = self.ports.sizer.measure(path)
        if cache is not None and sig is not None:
            cache.put_stat_cache(
                path,
                mtime_ns=sig[0],
                ctime_ns=sig[1],
                inode=sig[2],
                index_mtime_ns=sig[3],
                apparent_bytes=bm.apparent_bytes,
                exclusive_bytes=bm.exclusive_bytes,
                measure_source="du+btrfs" if bm.source is MeasureSource.BTRFS else bm.source.value,
            )
        return bm

    def _dir_age_hours(self, path: Path, now: float) -> float:
        try:
            return max(0.0, (now - self.ports.fs.stat(path).mtime) / 3600.0)
        except OSError:
            return 0.0

    def _artifact_safe(
        self,
        repo: Path,
        checkout: Path,
        path: Path,
        *,
        extra_cache_dirs: frozenset[str],
    ) -> bool:
        rel = str(path.relative_to(checkout))
        if self.ports.git.ls_files_tracked(checkout, rel):
            return False
        return ignored_is_redundant(checkout, repo, rel, self.ports.fs, extra_cache_dirs=extra_cache_dirs)

    def _discover_artifacts(
        self,
        worktree: Path,
        rules: tuple[BuildArtifactRule, ...],
    ) -> list[tuple[Path, BuildArtifactRule]]:
        """Bounded walk inside a kept worktree to find build artifacts without hardcoded repo layouts."""
        if not rules:
            return []
        fs = self.ports.fs
        max_depth = max(rule.max_depth for rule in rules)
        found: list[tuple[Path, BuildArtifactRule]] = []
        seen: set[Path] = set()
        stack: list[tuple[Path, int]] = [(worktree, 0)]

        while stack:
            current, depth = stack.pop()
            if fs.resolve(current) != current:
                continue
            for rule in rules:
                if depth > rule.max_depth:
                    continue
                art = current / rule.dir_name
                if art in seen:
                    continue
                if not fs.is_dir(art) or fs.is_symlink(art) or fs.resolve(art) != art:
                    continue
                if rule.marker_file and not fs.exists(current / rule.marker_file):
                    continue
                seen.add(art)
                found.append((art, rule))

            if depth >= max_depth:
                continue
            try:
                entries = fs.scandir_entries(current)
            except OSError:
                continue
            for child, cst in entries:
                if not cst.is_dir or cst.is_symlink or child.name in EXCLUDED_WALK_DIRS:
                    continue
                stack.append((child, depth + 1))

        found.sort(key=lambda pair: str(pair[0]))
        return found

    def _scan_one_repo(
        self,
        repo: Path,
        config: SweepConfig,
        guard: SafetyEvaluator,
        *,
        measure_bytes: bool,
        now: float,
        cache: LedgerPort | None,
    ) -> tuple[list[CleanupCandidate], KeptCounts, list[str]]:
        fs = self.ports.fs
        git = self.ports.git
        candidates: list[CleanupCandidate] = []
        kept = KeptCounts()
        errors: list[str] = []

        try:
            entries = git.worktree_list(repo)
            if not entries:
                return candidates, kept, errors
            main_repo = fs.resolve(entries[0].path)
        except (OSError, RuntimeError) as exc:
            errors.append(f"{repo}: {exc}")
            return candidates, kept, errors

        kept.repos = 1
        if main_repo != repo or not any(repo.is_relative_to(root) for root in config.roots):
            return candidates, kept, errors

        evidence = LandingEvidence(repo, git)
        base = evidence.trunk
        registered_paths = {fs.resolve(e.path) for e in entries}
        will_delete_worktrees: set[Path] = set()
        wt_root = main_repo / ".worktrees"

        if fs.is_symlink(wt_root):
            return candidates, kept, errors
        protected: set[Path] = set()
        busy = self.ports.proc.busy_entry_names(wt_root) if fs.is_dir(wt_root) else frozenset()
        idle_hours = config.worktree.idle_hours
        extra_cache_dirs = frozenset(rule.dir_name for rule in config.worktree.artifact_rules)

        # 1. Linked worktrees under .worktrees/
        for rec in entries[1:]:
            item = rec.path
            if not fs.exists(item):
                continue
            if item.parent != wt_root or item != fs.resolve(item) or rec.locked or item.name in busy:
                protected.add(item)
                kept.active += 1
                continue
            age_h = self._dir_age_hours(item, now)
            if age_h < idle_hours:
                protected.add(item)
                kept.active += 1
                continue
            if not guard.check_safe_to_delete(item).is_safe:
                protected.add(item)
                kept.active += 1
                continue
            try:
                decision = classify_worktree(item, evidence, rec.head, git, fs)
            except (OSError, RuntimeError, KeyError) as exc:
                protected.add(item)
                errors.append(f"{item}: {exc}")
                continue
            match decision:
                case WorktreeDecision.ELIGIBLE:
                    bm = self._measure_cached(item, cache, kept) if measure_bytes else None
                    will_delete_worktrees.add(item)
                    candidates.append(
                        WorktreeCandidate(
                            path=item,
                            repo=main_repo,
                            head=rec.head,
                            reason=f"landed on {base} and all ignored cache entries, if present, have a surviving copy",
                            age_hours=round(age_h, 1),
                            bytes_measure=bm,
                        )
                    )
                case WorktreeDecision.DIRTY:
                    kept.dirty += 1
                case WorktreeDecision.UNPUSHED:
                    kept.unpushed += 1
                case WorktreeDecision.LANDED_WITH_IGNORED:
                    kept.landed_with_ignored += 1
                case _ as unreachable:
                    assert_never(unreachable)

        wt_entries: tuple[Path, ...] = ()
        if fs.is_dir(wt_root):
            try:
                wt_entries = tuple(sorted(fs.iterdir(wt_root)))
            except OSError as exc:
                errors.append(f"{wt_root}: {exc}")

        # 2. Unregistered empty orphan directories under .worktrees/
        for entry in wt_entries:
            if not fs.is_dir(entry) or fs.is_symlink(entry):
                continue
            rp = fs.resolve(entry)
            if rp in registered_paths:
                continue
            age_h = self._dir_age_hours(rp, now)
            if age_h < idle_hours or rp.name in busy:
                kept.active += 1
                continue
            try:
                if fs.iterdir(rp):
                    kept.dirty += 1
                    continue
            except OSError as exc:
                errors.append(f"{rp}: {exc}")
                continue
            if not guard.check_safe_to_delete(rp).is_safe:
                kept.active += 1
                continue
            bm = self._measure_cached(rp, cache, kept) if measure_bytes else None
            will_delete_worktrees.add(rp)
            candidates.append(
                OrphanDirCandidate(
                    path=rp,
                    repo=main_repo,
                    reason="empty unregistered directory in .worktrees/",
                    age_hours=round(age_h, 1),
                    bytes_measure=bm,
                )
            )

        # 3. Rebuildable build artifacts inside kept idle worktrees
        if config.worktree.prune_build_artifacts:
            for entry in wt_entries:
                if not fs.is_dir(entry) or fs.is_symlink(entry):
                    continue
                rp = fs.resolve(entry)
                if rp in will_delete_worktrees or rp in protected or rp not in registered_paths:
                    continue
                for art, rule in self._discover_artifacts(rp, config.worktree.artifact_rules):
                    age_h = self._dir_age_hours(art, now)
                    if age_h < idle_hours:
                        continue
                    try:
                        if not self._artifact_safe(repo, rp, art, extra_cache_dirs=extra_cache_dirs):
                            continue
                    except (OSError, RuntimeError) as exc:
                        errors.append(f"{art}: {exc}")
                        continue
                    if not guard.check_safe_to_delete(art).is_safe:
                        continue
                    bm = self._measure_cached(art, cache, kept) if measure_bytes else None
                    rel_art = str(art.relative_to(rp))
                    candidates.append(
                        BuildArtifactCandidate(
                            kind=rule.kind,
                            path=art,
                            repo=main_repo,
                            worktree=rp,
                            reason=f"rebuildable {rel_art} idle >= {idle_hours:g}h",
                            age_hours=round(age_h, 1),
                            bytes_measure=bm,
                        )
                    )

        # 4. Local branches merged into base ref
        if config.worktree.prune_merged_branches and base is not None:
            checked_out = {
                e.branch.removeprefix("refs/heads/")
                for e in entries
                if fs.resolve(e.path) not in will_delete_worktrees and e.branch.startswith("refs/heads/")
            }
            try:
                for br in git.merged_branches(main_repo, base):
                    if (br.upstream and br.track_short not in ("<", "=")) or (not br.upstream and not br.merged_into_head):
                        continue
                    if not br.name or br.name in ("main", "master") or br.name in checked_out:
                        continue
                    candidates.append(
                        MergedBranchCandidate(
                            repo=main_repo,
                            branch_name=br.name,
                            head=br.head,
                            reason=f"local branch merged into {base}",
                        )
                    )
            except (OSError, RuntimeError) as exc:
                errors.append(f"{main_repo} branch scan: {exc}")

        return candidates, kept, errors

    def _docker_idle_hours(self, config: SweepConfig, resource: DockerResourceKind) -> float:
        match resource:
            case DockerResourceKind.BUILD_CACHE:
                return config.docker.build_cache_idle_hours
            case DockerResourceKind.UNUSED_IMAGES:
                return config.docker.images_days * 24.0
            case DockerResourceKind.UNUSED_VOLUMES:
                return 0.0
            case _ as unreachable:
                assert_never(unreachable)

    def _scan_docker(self, config: SweepConfig) -> tuple[list[CleanupCandidate], list[str]]:
        if not config.docker.enabled or not self.ports.docker.available():
            return [], []
        order = (
            DockerResourceKind.BUILD_CACHE,
            DockerResourceKind.UNUSED_IMAGES,
            DockerResourceKind.UNUSED_VOLUMES,
        )
        candidates: list[CleanupCandidate] = []
        errors: list[str] = []
        for resource in order:
            if resource not in config.docker.resources:
                continue
            age_h = self._docker_idle_hours(config, resource)
            try:
                summary = self.ports.docker.resource_summary(resource, max(1, int(age_h)))
            except (OSError, RuntimeError, ValueError, KeyError) as exc:
                errors.append(f"Docker {resource.value} unavailable: {exc}")
                continue
            if summary.reclaimable_bytes < config.docker.min_reclaimable_bytes:
                continue
            candidates.append(
                DockerCacheCandidate(
                    path=summary.root_path,
                    reason=summary.reason,
                    age_hours=age_h,
                    bytes_measure=ByteMeasure(summary.reclaimable_bytes, summary.reclaimable_bytes, MeasureSource.DOCKER),
                    resource=resource,
                    age_filtered=summary.age_filtered,
                )
            )
        return candidates, errors

    def _inactive_session_mtime(
        self,
        path: Path,
        guard: SafetyEvaluator,
        cutoff: float,
        busy: frozenset[str],
        mounts: tuple[Path, ...],
    ) -> float | None:
        fs = self.ports.fs
        if fs.is_symlink(path) or fs.resolve(path) != path or path.name in busy or guard.has_live_link(path):
            return None
        info = fs.lstat(path)
        if (
            info.uid != fs.current_uid()
            or not (info.mtime < cutoff)
            or not (info.is_reg or info.is_dir)
            or any(mount.is_relative_to(path) for mount in mounts)
        ):
            return None
        _, _, newest, problem, _ = inspect_tree(path, info.dev, info, fs)
        return newest if problem is None and newest < cutoff else None

    def _scan_agent_sessions(
        self,
        config: SweepConfig,
        guard: SafetyEvaluator,
        now: float,
        *,
        measure_bytes: bool,
    ) -> list[CleanupCandidate]:
        if not config.sessions.enabled or not config.sessions.roots:
            return []
        fs = self.ports.fs
        cutoff = now - config.sessions.days * DAY
        mounts = self.ports.proc.mounts()
        out: list[CleanupCandidate] = []

        for root in config.sessions.roots:
            if fs.is_symlink(root) or not fs.is_dir(root) or fs.resolve(root) != root:
                continue
            try:
                entries = fs.iterdir(root)
            except OSError:
                continue
            busy = self.ports.proc.busy_entry_names(root)
            for entry in entries:
                try:
                    newest = self._inactive_session_mtime(entry, guard, cutoff, busy, mounts)
                    if newest is None:
                        continue
                    if measure_bytes:
                        bm: ByteMeasure | None = self.ports.sizer.measure(entry)
                    elif fs.is_file(entry):
                        size = fs.stat(entry).size
                        bm = ByteMeasure(size, size, MeasureSource.STAT) if size else None
                    else:
                        bm = None
                except OSError:
                    continue
                out.append(
                    AgentSessionCandidate(
                        path=entry,
                        root=root,
                        reason=f"agent session inactive >= {config.sessions.days:g}d",
                        age_hours=round((now - newest) / 3600.0, 1),
                        retention_days=config.sessions.days,
                        bytes_measure=bm,
                    )
                )
        return out

    def _scan_retention(
        self,
        config: SweepConfig,
        guard: SafetyEvaluator,
        now: float,
        *,
        measure_bytes: bool,
        home: Path,
    ) -> tuple[list[CleanupCandidate], list[str]]:
        fs = self.ports.fs
        candidates: list[CleanupCandidate] = []
        errors: list[str] = []
        busy_cache: dict[Path, frozenset[str]] = {}
        mounts = self.ports.proc.mounts()

        def is_safe_path(path: Path) -> bool:
            if path.parent not in busy_cache:
                busy_cache[path.parent] = self.ports.proc.busy_entry_names(path.parent)
            return (
                not any(m.is_relative_to(path) for m in mounts)
                and path.name not in busy_cache[path.parent]
                and guard.check_safe_to_delete(path).is_safe
            )

        try:
            for path in dump_paths(config.cache_retention.dump_roots, now - config.cache_retention.dump_days * DAY, fs):
                if is_safe_path(path):
                    candidates.append(
                        CacheDumpCandidate(
                            path=path,
                            root=path.parent,
                            reason=f"Scratch dump inactive for at least {config.cache_retention.dump_days:g} days",
                            age_hours=(now - fs.stat(path).atime) / 3600.0,
                            retention_days=config.cache_retention.dump_days,
                            bytes_measure=self.ports.sizer.measure(path) if measure_bytes else None,
                        )
                    )
        except OSError as exc:
            errors.append(f"Scratch dump retention: {exc}")

        try:
            snap_matches, snap_errors = expired_snapshots(
                config.cache_retention.snapshot_groups,
                now - config.cache_retention.snapshot_days * DAY,
                snapshot_root_fn=lambda g: config.cache_retention.snapshot_root_for(g, home=home),
                snapshots=self.ports.snapshots,
                fs=fs,
            )
            errors.extend(snap_errors)
            for path, group, digest in snap_matches:
                if is_safe_path(path):
                    candidates.append(
                        SnapshotCandidate(
                            path=path,
                            group=group,
                            digest=digest,
                            reason=f"Base snapshot inactive for at least {config.cache_retention.snapshot_days:g} days; head, rollback, and sandbox parents kept",
                            retention_days=config.cache_retention.snapshot_days,
                            bytes_measure=self.ports.sizer.measure(path) if measure_bytes else None,
                        )
                    )
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
            errors.append(f"Microsandbox retention: {exc}")

        if config.report_retention.roots:
            try:
                rep_scan = scan_report_retention(
                    config.report_retention.roots,
                    retention_days=config.report_retention.days,
                    vault_roots=config.report_retention.vault_roots,
                    pins_path=config.report_retention.pins_path,
                    pins_url=config.report_retention.pins_url,
                    saved_path=config.report_retention.saved_path,
                    saved_url=config.report_retention.saved_url,
                    guard=guard,
                    fs=fs,
                    proc=self.ports.proc,
                    git=self.ports.git,
                    pin_store=self.ports.pins,
                    sizer=self.ports.sizer,
                    now=now,
                    home=home,
                    measure_bytes=measure_bytes,
                )
                errors.extend(rep_scan.errors)
                candidates.extend(rep_scan.candidates)
            except (OSError, ValueError) as exc:
                errors.append(f"Report retention: {exc}")

        if config.live_retention.enabled:
            try:
                live_scan = scan_live_retention(
                    config.live_retention,
                    state_port=self.ports.live_state,
                    guard=guard,
                    fs=fs,
                    proc=self.ports.proc,
                    sizer=self.ports.sizer,
                    now=now,
                    measure_bytes=measure_bytes,
                )
                errors.extend(live_scan.errors)
                candidates.extend(live_scan.candidates)
            except (OSError, ValueError) as exc:
                errors.append(f"Live retention: {exc}")

        return candidates, errors

    def _apply_candidate(
        self,
        cand: CleanupCandidate,
        fresh_guard: SafetyEvaluator,
        *,
        config: SweepConfig,
        home: Path,
    ) -> None:
        fs = self.ports.fs
        git = self.ports.git
        proc = self.ports.proc
        now = self.ports.clock.now()
        idle_hours = config.worktree.idle_hours
        extra_cache_dirs = frozenset(rule.dir_name for rule in config.worktree.artifact_rules)

        match cand:
            case WorktreeCandidate():
                entries = self._recheck_repo_checkout(cand.repo, cand.path, fresh_guard)
                entry = next((e for e in entries if e.path == cand.path), None)
                if (
                    entry is None
                    or entry.head != cand.head
                    or entry.locked
                    or cand.path.parent != cand.repo / ".worktrees"
                    or self._dir_age_hours(cand.path, now) < idle_hours
                    or classify_worktree(cand.path, LandingEvidence(cand.repo, git), cand.head, git, fs)
                    is not WorktreeDecision.ELIGIBLE
                ):
                    raise RuntimeError("worktree contents or commit changed since the audit")
                git.remove_worktree(cand.repo, cand.path)

            case OrphanDirCandidate():
                entries = self._recheck_repo_checkout(cand.repo, cand.path, fresh_guard)
                if (
                    cand.path.parent != cand.repo / ".worktrees"
                    or self._dir_age_hours(cand.path, now) < idle_hours
                    or any(e.path == cand.path for e in entries)
                    or fs.iterdir(cand.path)
                ):
                    raise RuntimeError("orphan changed since the audit")
                fs.rmdir(cand.path)

            case BuildArtifactCandidate():
                entries = self._recheck_repo_checkout(cand.repo, cand.path, fresh_guard)
                wt_root = cand.repo / ".worktrees"
                wt = wt_root / cand.path.relative_to(wt_root).parts[0]
                entry = next((e for e in entries if e.path == wt), None)
                if (
                    entry is None
                    or entry.locked
                    or self._dir_age_hours(cand.path, now) < idle_hours
                    or self._dir_age_hours(wt, now) < idle_hours
                    or not self._artifact_safe(cand.repo, wt, cand.path, extra_cache_dirs=extra_cache_dirs)
                ):
                    raise RuntimeError("build artifact changed since the audit")
                fs.rmtree(cand.path)

            case MergedBranchCandidate():
                entries = git.worktree_list(cand.repo)
                if not entries or fs.resolve(entries[0].path) != cand.repo:
                    raise RuntimeError("primary checkout changed since the audit")
                ref = f"refs/heads/{cand.branch_name}"
                if not cand.head or git.rev_parse_verify(cand.repo, ref) != cand.head:
                    raise RuntimeError("branch changed since the audit")
                if not LandingEvidence(cand.repo, git).landed(cand.head):
                    raise RuntimeError("branch is no longer verified as landed")
                git.delete_branch(cand.repo, cand.branch_name)

            case DockerCacheCandidate():
                self.ports.docker.prune_resource(cand.resource, max(1, int(cand.age_hours)))

            case AgentSessionCandidate():
                if (
                    cand.path.parent not in config.sessions.roots
                    or fs.is_symlink(cand.path)
                    or self._inactive_session_mtime(
                        cand.path,
                        fresh_guard,
                        now - cand.retention_days * DAY,
                        proc.busy_entry_names(cand.path.parent),
                        proc.mounts(),
                    )
                    is None
                ):
                    raise RuntimeError("session is active or changed since the audit")
                if fs.is_dir(cand.path):
                    fs.rmtree(cand.path)
                else:
                    fs.unlink(cand.path)

            case CacheDumpCandidate():
                mounts = proc.mounts()
                if (
                    fs.is_symlink(cand.path)
                    or fs.resolve(cand.path) != cand.path
                    or any(m.is_relative_to(cand.path) for m in mounts)
                    or cand.path.name in proc.busy_entry_names(cand.path.parent)
                    or not DUMP_NAME_RE.fullmatch(cand.path.name)
                    or not fs.observes_access(cand.path.parent)
                    or not expired_file(cand.path, now - cand.retention_days * DAY, fs)
                ):
                    raise RuntimeError("dump changed or was accessed since the audit")
                fs.unlink(cand.path)

            case SnapshotCandidate():
                mounts = proc.mounts()
                snap_matches, snap_errors = expired_snapshots(
                    (cand.group,),
                    now - cand.retention_days * DAY,
                    snapshot_root_fn=lambda g: config.cache_retention.snapshot_root_for(g, home=home),
                    snapshots=self.ports.snapshots,
                    fs=fs,
                )
                eligible = {(p, d) for p, _, d in snap_matches}
                if (
                    snap_errors
                    or any(m.is_relative_to(cand.path) for m in mounts)
                    or cand.path.name in proc.busy_entry_names(cand.path.parent)
                    or (cand.path, cand.digest) not in eligible
                ):
                    raise RuntimeError("snapshot eligibility changed since the audit")
                self.ports.snapshots.remove_snapshot(cand.digest)

            case ExpiredReportCandidate():
                report_rescan = scan_report_retention(
                    (cand.root,),
                    retention_days=cand.retention_days,
                    vault_roots=config.report_retention.vault_roots,
                    pins_path=config.report_retention.pins_path,
                    pins_url=config.report_retention.pins_url,
                    saved_path=config.report_retention.saved_path,
                    saved_url=config.report_retention.saved_url,
                    guard=fresh_guard,
                    fs=fs,
                    proc=proc,
                    git=git,
                    pin_store=self.ports.pins,
                    sizer=None,
                    now=now,
                    home=home,
                    measure_bytes=False,
                )
                if report_rescan.errors or all(c.path != cand.path for c in report_rescan.candidates):
                    raise RuntimeError("report became protected, modified, or busy since the audit")
                if fs.is_symlink(cand.path):
                    raise RuntimeError("refusing to delete symlink")
                if fs.is_dir(cand.path):
                    fs.rmtree(cand.path)
                else:
                    fs.unlink(cand.path)

            case LiveRetentionCandidate():
                live_rescan = scan_live_retention(
                    config.live_retention,
                    state_port=self.ports.live_state,
                    guard=fresh_guard,
                    fs=fs,
                    proc=proc,
                    sizer=None,
                    now=now,
                    measure_bytes=False,
                    rule_filter=cand.rule_kind,
                    target=cand.path if cand.rule_kind in PATH_TARGETED_RULES else None,
                )
                if live_rescan.errors or all(c.path != cand.path for c in live_rescan.candidates):
                    raise RuntimeError("live-protected target became active, modified, or unreachable since the audit")
                if fs.is_symlink(cand.path):
                    raise RuntimeError("refusing to delete symlink")
                if fs.is_dir(cand.path):
                    fs.rmtree(cand.path)
                else:
                    fs.unlink(cand.path)

            case _ as unreachable:
                assert_never(unreachable)

    def _recheck_repo_checkout(
        self,
        repo: Path,
        target: Path,
        fresh_guard: SafetyEvaluator,
    ) -> tuple[WorktreeRecord, ...]:
        entries = self.ports.git.worktree_list(repo)
        if not entries or self.ports.fs.resolve(entries[0].path) != repo:
            raise RuntimeError("primary checkout changed since the audit")
        wt_root = repo / ".worktrees"
        wt = wt_root / target.relative_to(wt_root).parts[0]
        if wt.name in self.ports.proc.busy_entry_names(wt_root) or not fresh_guard.check_safe_to_delete(wt).is_safe:
            raise RuntimeError("checkout is now in use or protected")
        return entries
