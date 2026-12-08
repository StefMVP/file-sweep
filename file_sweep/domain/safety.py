"""Pure safety guard enforcing root bounds, symlink rejection, live links, mounts, and active processes."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ..ports.protocols import FilesystemPort, ProcessPort
from .types import SafetyCheck, SafetyVerdict


class SafetyEvaluator:
    """Evaluates hard safety invariants using injected filesystem and process ports."""

    def __init__(
        self,
        *,
        allowed_roots: tuple[Path, ...],
        live_link_dirs: tuple[Path, ...] = (),
        fs: FilesystemPort,
        proc: ProcessPort,
        in_use_override: Callable[[Path], bool] | None = None,
    ) -> None:
        self._fs = fs
        self._proc = proc
        self._live_link_dirs = live_link_dirs
        self._in_use_override = in_use_override
        # Keep only non-symlink canonical allowed roots so symlinked roots never authorize deletion.
        valid_roots: list[Path] = []
        for root in allowed_roots:
            resolved = fs.resolve(root)
            if not fs.is_symlink(root) and resolved == root:
                valid_roots.append(resolved)
        self.allowed_roots = tuple(valid_roots)
        self._live_targets = proc.live_symlink_targets(live_link_dirs)
        self._mount_targets = proc.mounts()
        self._proc_cwds = proc.proc_cwds() if in_use_override is None else ()

    def fresh(self) -> SafetyEvaluator:
        return SafetyEvaluator(
            allowed_roots=self.allowed_roots,
            live_link_dirs=self._live_link_dirs,
            fs=self._fs,
            proc=self._proc,
            in_use_override=self._in_use_override,
        )

    def within_allowed_roots(self, path: Path) -> bool:
        rp = self._fs.resolve(path)
        return any(rp != root and rp.is_relative_to(root) for root in self.allowed_roots)

    def _has_symlink_component(self, path: Path, resolved: Path) -> bool:
        return bool(self._fs.is_symlink(path) or resolved != path)

    def has_live_link(self, path: Path) -> bool:
        rp = self._fs.resolve(path)
        return any(target.is_relative_to(rp) for target in self._live_targets)

    def has_nested_mount(self, path: Path) -> bool:
        rp = self._fs.resolve(path)
        return any(mount.is_relative_to(rp) for mount in self._mount_targets)

    def is_in_use(self, path: Path) -> bool:
        rp = self._fs.resolve(path)
        if self._in_use_override is not None:
            return bool(self._in_use_override(rp))
        return any(cwd == rp or cwd.is_relative_to(rp) for cwd in self._proc_cwds)

    def check_safe_to_delete(self, path: Path) -> SafetyCheck:
        rp = self._fs.resolve(path)
        if not self.within_allowed_roots(rp):
            return SafetyCheck(SafetyVerdict.OUTSIDE_ROOTS)
        if self._has_symlink_component(path, rp):
            return SafetyCheck(SafetyVerdict.IS_SYMLINK)
        if self.has_live_link(rp):
            return SafetyCheck(SafetyVerdict.LIVE_LINK_TARGET)
        if self.has_nested_mount(rp):
            return SafetyCheck(SafetyVerdict.NESTED_MOUNT)
        if self.is_in_use(rp):
            return SafetyCheck(SafetyVerdict.IN_USE)
        return SafetyCheck(SafetyVerdict.SAFE)
