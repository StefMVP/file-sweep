"""Git CLI adapter and read-only signed Land receipt verifier."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import subprocess
import tempfile
from contextlib import closing
from pathlib import Path
from typing import Any

from ..domain.types import BranchRecord, WorktreeRecord

_SHA_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_GIT_AMBIENT_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
)


def run_git(repo: Path, *args: str, timeout: int = 120) -> str:
    env = os.environ.copy()
    for key in _GIT_AMBIENT_VARS:
        env.pop(key, None)
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1")
    proc = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-C", str(repo), *args],
        capture_output=True,
        env=env,
        timeout=timeout,
        check=False,
    )
    if proc.returncode:
        raise RuntimeError(os.fsdecode(proc.stderr).strip() or f"git {args[0]} failed")
    return os.fsdecode(proc.stdout)


def _local_land_state_is_trusted(repo: Path, state: Path) -> bool:
    if run_git(repo, "ls-files", "-z", "--", ".land"):
        return False
    for name in ("", "queue.db", "mirror.git", "config.json", "land_ed25519.pub", "queue.db-wal", "queue.db-shm"):
        path = state / name
        if name in ("queue.db-wal", "queue.db-shm") and not os.path.lexists(path):
            continue
        st = path.lstat()
        expected_type = stat.S_ISDIR if name in ("", "mirror.git") else stat.S_ISREG
        if not expected_type(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
            return False
    return True


def _verify_ssh_note_signature(note: dict[str, Any], key: Path) -> bool:
    note_copy = dict(note)
    signature = note_copy.pop("signature")
    payload = json.dumps(note_copy, sort_keys=True, separators=(",", ":")).encode()
    with tempfile.TemporaryDirectory(prefix="file-sweep-receipt-") as tmp:
        allowed = Path(tmp) / "signers"
        sig = Path(tmp) / "signature"
        allowed.write_text("land-bot " + key.read_text(encoding="utf-8").strip() + "\n", encoding="utf-8")
        sig.write_text(str(signature), encoding="utf-8")
        result = subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", "land-bot", "-n", "land-receipt-v1", "-s", str(sig)],
            input=payload,
            capture_output=True,
            timeout=10,
            check=False,
        )
    return result.returncode == 0


class GitCliAdapter:
    """Real Git subprocess adapter implementing GitPort."""

    def worktree_list(self, repo: Path) -> tuple[WorktreeRecord, ...]:
        raw = run_git(repo, "worktree", "list", "--porcelain", "-z")
        records: list[WorktreeRecord] = []
        for block in raw.rstrip("\0").split("\0\0"):
            if not block:
                continue
            fields: dict[str, str] = {}
            for line in block.split("\0"):
                if " " in line:
                    k, v = line.split(" ", 1)
                    fields[k] = v
                elif line:
                    fields[line] = "1"
            if "worktree" not in fields:
                continue
            records.append(
                WorktreeRecord(
                    path=Path(fields["worktree"]),
                    head=fields.get("HEAD", ""),
                    branch=fields.get("branch", ""),
                    locked="locked" in fields,
                )
            )
        return tuple(records)

    def origin_trunk(self, repo: Path) -> str | None:
        try:
            ref = run_git(repo, "symbolic-ref", "refs/remotes/origin/HEAD").strip()
        except RuntimeError:
            refs = run_git(
                repo,
                "for-each-ref",
                "--format=%(refname)",
                "refs/remotes/origin/main",
                "refs/remotes/origin/master",
            ).splitlines()
            ref = refs[0] if len(refs) == 1 else ""
        if not ref.startswith("refs/remotes/origin/"):
            return None
        return ref

    def git_common_dir(self, path: Path) -> Path:
        return Path(run_git(path, "rev-parse", "--path-format=absolute", "--git-common-dir").strip())

    def worktree_identity(self, path: Path) -> tuple[Path, Path, str]:
        lines = run_git(
            path,
            "rev-parse",
            "--path-format=absolute",
            "--show-toplevel",
            "--git-common-dir",
            "HEAD",
        ).splitlines()
        if len(lines) != 3:
            raise RuntimeError("unexpected git rev-parse output")
        return Path(lines[0]), Path(lines[1]), lines[2]

    def ls_files_flags(self, path: Path) -> tuple[str, ...]:
        raw = run_git(path, "ls-files", "-v", "-z")
        return tuple(entry[0] for entry in raw.split("\0") if entry)

    def ls_files_tracked(self, repo: Path, rel_path: str | None = None) -> tuple[str, ...]:
        try:
            run_git(repo, "rev-parse", "--show-toplevel", timeout=10)
        except RuntimeError as exc:
            if "not a git repository" in str(exc).lower():
                return ()
            raise
        args = ("ls-files", "-z", "--", rel_path) if rel_path is not None else ("ls-files", "-z")
        raw = run_git(repo, *args, timeout=15)
        return tuple(entry for entry in raw.split("\0") if entry)

    def status_porcelain(self, path: Path) -> tuple[str, ...]:
        raw = run_git(
            path,
            "status",
            "--porcelain=v1",
            "-z",
            "--ignore-submodules=none",
            "--ignored=matching",
            "--untracked-files=normal",
        )
        return tuple(entry for entry in raw.split("\0") if entry)

    def rev_list_not(self, repo: Path, head: str, not_ref: str) -> tuple[str, ...]:
        return tuple(run_git(repo, "rev-list", head, "--not", not_ref).splitlines())

    def is_shallow(self, repo: Path) -> bool:
        return run_git(repo, "rev-parse", "--is-shallow-repository").strip() == "true"

    def merged_branches(self, repo: Path, base_ref: str) -> tuple[BranchRecord, ...]:
        merged_out = run_git(
            repo,
            "for-each-ref",
            f"--merged={base_ref}",
            "--format=%(refname:short)%09%(upstream)%09%(upstream:trackshort)%09%(objectname)",
            "refs/heads",
        )
        head_merged = set(run_git(repo, "branch", "--merged", "HEAD", "--format=%(refname:short)").splitlines())
        records: list[BranchRecord] = []
        for line in merged_out.splitlines():
            br, upstream, track, head = line.split("\t")
            records.append(
                BranchRecord(
                    name=br,
                    upstream=upstream,
                    track_short=track,
                    head=head,
                    merged_into_head=br in head_merged,
                )
            )
        return tuple(records)

    def rev_parse_verify(self, repo: Path, ref: str) -> str:
        return run_git(repo, "rev-parse", "--verify", ref).strip()

    def remove_worktree(self, repo: Path, path: Path) -> None:
        run_git(repo, "worktree", "remove", "--", str(path), timeout=300)

    def delete_branch(self, repo: Path, branch_name: str) -> None:
        run_git(repo, "branch", "-d", "--", branch_name)

    def verify_land_receipt(self, repo: Path, trunk: str, commit_sha: str) -> bool:
        state = repo / ".land"
        mirror = state / "mirror.git"
        db = state / "queue.db"
        ref = f"refs/land/sub/{commit_sha}"
        try:
            if not db.is_file() or not _local_land_state_is_trusted(repo, state):
                return False
            config = json.loads((state / "config.json").read_bytes())
            branch = trunk.removeprefix("refs/remotes/origin/")
            if (
                config["branch"] != branch
                or config["remote_url"] != run_git(repo, "remote", "get-url", "origin").strip()
                or config["mirror_path"] != str(mirror)
                or config["db_path"] != str(db)
            ):
                return False
            with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
                conn.execute("PRAGMA trusted_schema=OFF")
                rows = conn.execute(
                    """SELECT s.id, s.landed_sha, b.id, b.tip_sha
                       FROM submissions s JOIN batches b ON s.batch_id = b.id
                       WHERE s.commit_sha = ? AND s.source_ref = ? AND s.status = 'landed'
                         AND b.status = 'landed' AND b.exit_code = 0""",
                    (commit_sha, ref),
                ).fetchall()
            if len(rows) != 1:
                return False
            kept = run_git(mirror, "for-each-ref", "--format=%(objectname)", ref).strip()
            if kept and kept != commit_sha:
                return False
            sid, landed, batch, tip = rows[0]
            if not all(isinstance(h, str) and _SHA_RE.fullmatch(h) for h in (landed, tip)):
                return False
            run_git(repo, "merge-base", "--is-ancestor", tip, trunk)
            note = json.loads(run_git(mirror, "notes", "--ref=land-receipts", "show", tip))
            if note["schema"] != 1 or note["commit_sha"] != tip or note["batch_id"] != batch or note["branch"] != branch:
                return False
            ids = note["submission_ids"]
            base = note["base_sha"]
            if (
                not isinstance(ids, list)
                or not all(type(i) is int for i in ids)
                or len(set(ids)) != len(ids)
                or sid not in ids
                or not isinstance(base, str)
                or not _SHA_RE.fullmatch(base)
            ):
                return False
            run_git(repo, "merge-base", "--is-ancestor", base, tip)
            chain = run_git(repo, "rev-list", "--first-parent", "--reverse", f"{base}..{tip}").splitlines()
            if len(chain) not in (len(ids), len(ids) + 1):
                return False
            expected = tip if sid == ids[-1] else chain[ids.index(sid)]
            if landed != expected:
                return False
            return note["tree_sha"] == run_git(repo, "rev-parse", tip + "^{tree}").strip() and _verify_ssh_note_signature(
                note, state / "land_ed25519.pub"
            )
        except (OSError, RuntimeError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError):
            return False
