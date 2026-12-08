"""Pure worktree classification and redundant-cache verification rules."""

from __future__ import annotations

from pathlib import Path

from ..ports.protocols import FilesystemPort, GitPort
from .types import WorktreeDecision

CACHE_DIRS = frozenset(
    {
        ".venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "target",
        ".next",
    }
)
TAGGED_CACHE_DIRS = frozenset({".pytest_cache", ".ruff_cache", ".mypy_cache", "target"})
CACHEDIR_TAG_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"
FORBIDDEN_IGNORED_PARTS = frozenset({"..", ".worktrees", ".git", ".land"})


class LandingEvidence:
    """Cache verified commits for one repository within a single scan."""

    def __init__(self, repo: Path, git: GitPort) -> None:
        self.repo = repo
        self._git = git
        self.trunk = git.origin_trunk(repo)
        self.common_dir = git.git_common_dir(repo)
        self._verified: dict[str, bool] = {}

    def landed(self, head: str) -> bool:
        if not self.trunk:
            return False
        missing = self._git.rev_list_not(self.repo, head, self.trunk)
        if missing and self._git.is_shallow(self.repo):
            return False
        for sha in missing:
            if sha not in self._verified:
                self._verified[sha] = self._git.verify_land_receipt(self.repo, self.trunk, sha)
            if not self._verified[sha]:
                return False
        return True


def is_pure_pycache(path: Path, fs: FilesystemPort) -> bool:
    """Return True when path is a __pycache__ directory holding only regular .pyc/.pyo files."""
    st = fs.lstat(path)
    if path.name != "__pycache__" or not st.is_dir:
        return False
    for child in fs.iterdir(path):
        cst = fs.lstat(child)
        if not cst.is_reg or child.suffix not in (".pyc", ".pyo"):
            return False
    return True


def is_tagged_cache_dir(
    path: Path,
    fs: FilesystemPort,
    *,
    extra_tagged_dirs: frozenset[str] = frozenset(),
) -> bool:
    """Return True when path is a recognized cache dir carrying a valid CACHEDIR.TAG and no symlinks."""
    allowed_names = TAGGED_CACHE_DIRS | extra_tagged_dirs
    st = fs.lstat(path)
    if path.name not in allowed_names or not st.is_dir:
        return False
    tag = path / "CACHEDIR.TAG"
    try:
        tst = fs.lstat(tag)
        if not tst.is_reg:
            return False
        header = fs.read_head(tag, len(CACHEDIR_TAG_SIGNATURE))
        if not header.startswith(CACHEDIR_TAG_SIGNATURE):
            return False
    except OSError:
        return False
    stack = [path]
    while stack:
        cur = stack.pop()
        for child, cst in fs.scandir_entries(cur):
            if cst.is_symlink:
                return False
            if cst.is_dir:
                stack.append(child)
    return True


def retained_copy(source: Path, copy: Path, fs: FilesystemPort) -> bool:
    """Require a surviving counterpart in the primary checkout for every entry, including hidden files."""
    if source.name == ".git":
        return False
    src = fs.lstat(source)
    dst = fs.lstat(copy)
    if src.is_symlink:
        if dst.is_symlink:
            return fs.readlink(source) == fs.readlink(copy)
        return fs.resolve(source, strict=True) == copy
    if src.mode != dst.mode:
        return False
    if src.is_dir:
        if fs.same_stat(src, dst):
            return False
        return all(retained_copy(child, copy / child.name, fs) for child in fs.iterdir(source))
    if not src.is_reg or src.size != dst.size:
        return False
    if fs.same_stat(src, dst):
        return src.nlink > 1 and not fs.same_file(source.parent, copy.parent)
    left_chunks = fs.iter_file_chunks(source)
    right_chunks = fs.iter_file_chunks(copy)
    for left, right in zip(left_chunks, right_chunks, strict=False):
        if left != right:
            return False
    return next(left_chunks, None) is None and next(right_chunks, None) is None


def ignored_is_redundant(
    path: Path,
    repo: Path,
    name: str,
    fs: FilesystemPort,
    *,
    extra_cache_dirs: frozenset[str] = frozenset(),
) -> bool:
    rel = Path(name)
    allowed_cache_dirs = CACHE_DIRS | extra_cache_dirs
    if rel.is_absolute() or FORBIDDEN_IGNORED_PARTS.intersection(rel.parts) or not allowed_cache_dirs.intersection(rel.parts):
        return False
    try:
        source, copy = path / rel, repo / rel
        if fs.resolve(source.parent) != source.parent:
            return False
        if is_pure_pycache(source, fs) or is_tagged_cache_dir(source, fs, extra_tagged_dirs=extra_cache_dirs):
            return True
        if fs.resolve(copy.parent) != copy.parent:
            return False
        return retained_copy(source, copy, fs)
    except (OSError, RuntimeError):
        return False


def classify_worktree(
    path: Path,
    evidence: LandingEvidence,
    head: str,
    git: GitPort,
    fs: FilesystemPort,
) -> WorktreeDecision:
    """Classify a linked worktree using explicit states; only ELIGIBLE permits removal."""
    toplevel, common_dir, actual_head = git.worktree_identity(path)
    if (toplevel, common_dir, actual_head) != (path, evidence.common_dir, head):
        return WorktreeDecision.DIRTY
    flags = git.ls_files_flags(path)
    if any(flag and (flag.islower() or flag == "S") for flag in flags):
        return WorktreeDecision.DIRTY
    status_entries = git.status_porcelain(path)
    if any(entry and not entry.startswith("!! ") for entry in status_entries):
        return WorktreeDecision.DIRTY
    if not evidence.landed(head):
        return WorktreeDecision.UNPUSHED
    for entry in status_entries:
        if entry and not ignored_is_redundant(path, evidence.repo, entry[3:], fs):
            return WorktreeDecision.LANDED_WITH_IGNORED
    return WorktreeDecision.ELIGIBLE
