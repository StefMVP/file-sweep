<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/banner-dark.webp">
  <img src="docs/readme/banner-light.webp" width="100%" alt="file-sweep treemap of a home directory with Rust target and Next.js caches marked as cleanup candidates beside a 29.1 GiB estimate">
</picture>

# file-sweep

Find what fills a Linux development machine and safely clean idle Git worktrees, rebuildable build caches, and stale temporary files.

## Why

- **One read-only view.** `file-sweep scan` shows free space, the largest folders and files with creation/modification/access times, and live cleanup candidates.
- **No accidental data loss.** Linked worktrees stay in place if they are active, locked, dirty, unpushed, or carry unique ignored files.
- **Live recheck before deletion.** Every candidate is verified again right before removal against processes, mounts, live symlinks, Git state, and report pins.
- **Honest byte accounting.** Separates GNU `du` apparent bytes, Btrfs exclusive extent estimates, and observed filesystem free-space changes in an audit ledger.
- **Self-contained reports and timers.** Writes a single-file HTML report and ships optional `systemd` user timers for nightly maintenance.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/safety-flow-dark.webp">
  <img src="docs/readme/safety-flow-light.webp" width="100%" alt="Two-stage safety check: candidates pass scope, symlink, process, mount, Git, and pin rechecks before deletion; dirty, live-linked, and pinned items stay">
</picture>

## Quick start

You need Linux, Python 3.12 or later, GNU coreutils, and Git. `util-linux` (`findmnt`), Docker, and `btrfs-progs` enable their respective checks when installed.

```sh
uv tool install git+https://github.com/StefMVP/file-sweep
file-sweep init
file-sweep scan
file-sweep clean --dry-run
file-sweep report
```

`file-sweep scan` measures your home directory and caches the inventory for 24 hours. Use `--under DIR` to scope both inventory and audit, `--refresh` to measure again, and `--json` for scripts.

## Compared with other tools

| | Disk inventory | Git worktree & branch checks | Live process & symlink guards | Cross-platform | Language ecosystems |
| --- | --- | --- | --- | --- | --- |
| **file-sweep** | Yes, cached + HTML report | Yes, origin trunk & signed [land](https://github.com/StefMVP/land) receipts | Yes, `/proc`, mounts, live links | Linux only | Rust, Next.js, pytest, custom rules |
| [kondo](https://github.com/tbillington/kondo) | Project artifacts only | No | Prompt confirmation | Linux, macOS, Windows | 20+ ecosystems |
| [dust](https://github.com/bootandy/dust) | Yes, terminal tree | No | Read-only | Linux, macOS, Windows | Any files |
| [ncdu](https://github.com/rofl0r/ncdu) | Yes, interactive TUI | No | Interactive delete prompt | Linux, macOS, BSD | Any files |

Use `file-sweep` for automated or dry-run cleanup of Linux dev machines where Git worktrees, build caches, and `/tmp` accumulate daily. Use `kondo` for one-shot multi-language cleanup across operating systems, or `dust`/`ncdu` for interactive tree exploration.

## Configure

Run `file-sweep init` to write `~/.config/file-sweep/config.toml`. All settings are optional; when no config file exists, `roots` defaults to empty so nothing is scanned until configured or passed via `--under`.

```toml
roots = ["~/src"]                           # repositories to scan for worktrees, branches, and caches
idle_hours = 24.0                           # inactivity cutoff for worktrees, orphans, and build caches
live_link_dirs = ["~/.local/bin", "~/.config/systemd/user"]

prune_build_artifacts = true                # target/ & .next/ up to depth 2; .pytest_cache/ up to depth 1
prune_merged_branches = true                # deletes local branches merged into origin trunk
prune_docker = false                        # opt-in: idle Docker build cache (--all --filter until=docker_idle_hours)
docker_idle_hours = 168.0                   # default 7d so warm Docker layers survive weekends
prune_docker_images = false                 # opt-in: unused Docker images older than docker_images_days (keeps label=keep=true)
docker_images_days = 7.0
prune_docker_volumes = false                # opt-in: unreferenced anonymous Docker volumes only (never named volumes)
prune_agent_sessions = false                # opt-in: inactive transcripts in session_roots
session_roots = []                          # e.g. ["~/.claude/projects", "~/.codex/sessions"]
session_days = 14.0

prune_tmp = true                            # stale entries owned by you in tmp_root (bytes + inode pressure aware)
tmp_root = "/tmp"
tmp_extra_roots = []                        # optional extra disk tmp roots (e.g. ["/var/tmp"], baseline age cutoff)
tmp_age_hours = 24.0
tmp_protected_names = []                    # extra glob patterns kept in tmp_root
tmp_inner_prune_globs = ["NuGetScratch*/lock", "pytest-of-*"]
tmp_warn_pct = 60.0                         # tighten to tmp_elevated_age_hours (4h) above 60% bytes or inodes
tmp_critical_pct = 80.0                     # tighten to tmp_critical_age_hours (0.5h) above 80% bytes or inodes
tmp_target_pct = 50.0                       # stop pressure-only deletions below 50% bytes and inodes
job_cache_roots = []                        # e.g. ["~/.cache/fleet-git"]: idle slugs and leaked runs/*, outputs/*, sim-mutant-*
job_cache_idle_hours = 48.0                 # keep job caches with any change newer than this
session_roots = []                          # agent transcripts; scratch rules never remove them
# min_free_gib = 200.0                      # optional free-space floor for `clean`
# alert_free_gib = 100.0                    # fail loudly if free space stays below this GiB floor after `clean`
# state_dir = "~/.local/state/file-sweep"   # ledger, inventory cache, and default HTML report dir
# external_hooks = []                       # optional hooks run only on unscoped `file-sweep clean`
workers = 8                                 # parallel repository scan workers (1..32)

[[scratch_roots]]                           # idle direct children of a root: ad hoc targets, venvs, eval stages
path = "~/.cache"
days = 10.0                                 # keep a child with any change newer than this (minimum 7)
keep = ["uv", "huggingface"]                # child-name globs that always stay (tool-managed caches)

[[scratch_roots]]                           # a root outside the cache must set markers
path = "~/.local/share"
markers = ["CACHEDIR.TAG", "pyvenv.cfg"]    # only children with a valid cache tag or venv config qualify
```

<details>
<summary><b>Commands</b></summary>

| Command | Use |
| --- | --- |
| `file-sweep init` | Write `~/.config/file-sweep/config.toml`. |
| `file-sweep scan [--under DIR] [--refresh] [--json]` | Show free space, largest folders and files, and live cleanup candidates. |
| `file-sweep children DIR [--json]` | List each direct child of `DIR` with size, newest write, and the rule outcome: `remove`, `keep` with a reason, or `no rule`. |
| `file-sweep audit [--under DIR] [--idle-hours H] [--json]` | Rank cleanup candidates without deleting. |
| `file-sweep clean [--dry-run] [--under DIR] [--if-free-below-gib N]` | Preview or apply the cleanup policy and record receipts in SQLite. |
| `file-sweep tmp [--dry-run] [--root DIR] [--age-hours H] [--no-pressure]` | Preview or sweep stale temporary entries with tmpfs byte/inode pressure relief. |
| `file-sweep reports [--dry-run \| --apply] [--days D]` | Preview or apply protected report retention. |
| `file-sweep report [--under DIR] [--output PATH] [--refresh]` | Write a self-contained HTML disk report (default: `~/.local/state/file-sweep/report.html`). |
| `file-sweep stats [--days N]` | Show recent cleanup totals, observed free-space receipts, and tips. |
| `file-sweep drives` | Show live free space on the home filesystem. |

Run `file-sweep <command> --help` for all options.

</details>

<details>
<summary><b>Safety rules and byte accounting</b></summary>

- **Worktrees and build caches.** Run the audit on a primary checkout to inspect `.worktrees/` and merged branches. File Sweep verifies origin trunk ancestry or signed local [land](https://github.com/StefMVP/land) batch receipts for every commit. Active, locked, dirty, assume-unchanged, and unpushed checkouts stay in place. Ignored files inside a landed worktree or build cache must be pure `__pycache__`, carry a valid `CACHEDIR.TAG` with no symlinks, or have a byte-identical surviving copy in the primary checkout.
- **Custom build rules.** Add `[[build_artifact_rules]]` entries (`dir_name`, `marker_file`, `max_depth`) to match other build systems.
- **Temporary files.** `file-sweep tmp` removes stale entries under `tmp_root` (and stale children inside allowlisted shared scratch containers such as `NuGetScratch*/lock` and `pytest-of-*`) owned by the current user, older than the cutoff across their subtree, on the same filesystem, not sockets, not mount points, not protected names, and not held by any process (`cwd`, open `fd`, `mmap`, or bound Unix socket). When byte or inode usage crosses `tmp_warn_pct` or `tmp_critical_pct` (such as on RAM-backed `tmpfs`), it tightens the age cutoff for non-busy entries, prioritizes the largest hogs for the active driver, and stops once usage drops below `tmp_target_pct`. Symlinks are unlinked without touching their targets.
- **Byte counts.** Filesystem candidates report GNU `du` apparent bytes and, on Btrfs, a separate exclusive extent estimate. Cleanup receipts record observed `statvfs` free-space deltas before and after each run.

</details>

<details>
<summary><b>Optional nightly maintenance</b></summary>

The wheel includes `systemd` user units that run `file-sweep clean --json` followed by `file-sweep report --refresh` each night around 03:00 local time. Preview with `file-sweep clean --dry-run` before enabling.

```sh
units="$(uv tool dir)/file-sweep/share/file-sweep/systemd"
install -Dm644 -t ~/.config/systemd/user "$units"/file-sweep-maintenance.{service,timer}
systemctl --user daemon-reload
systemctl --user enable --now file-sweep-maintenance.timer
```

The service runs `~/.local/bin/file-sweep`. Stop scheduled runs with `systemctl --user disable --now file-sweep-maintenance.timer`. A packaged 15-minute `/tmp` tmpfs relief timer (`file-sweep-tmp.{service,timer}`) is also shipped in `share/file-sweep/systemd`.

</details>

<details>
<summary><b>Optional cache and report retention</b></summary>

- **Scratch roots.** Each `[[scratch_roots]]` child gets exactly one outcome: removed once nothing in it changed for `days` and no process uses it, or kept for a named reason (keep list, hidden name, agent sessions, another rule's root, no rebuild marker, recent write, or safety guard). Roots outside `$XDG_CACHE_HOME` must set `markers`. The old `cache_scratch_*` keys stop config loading with a pointer to this table.
- **Scratch dumps.** Set `cache_dump_roots` to explicit subdirectories under `$XDG_CACHE_HOME` (default `~/.cache`) to remove direct child `.dump` files (including `.gz`, `.zst`, `.xz`, `.bz2` compressed dumps) older than `cache_dump_days` (default 10) across access, modification, and change times.
- **Microsandbox base snapshots.** Set `snapshot_groups` (and optional `snapshot_base_dir`) to prune old independent raw snapshots after at least `snapshot_days` (floor 10), keeping the current head, newest ready rollback copy, parent-referenced snapshots, and `.keep`-pinned entries.
- **Protected reports.** Set `report_retention_roots`, `report_retention_days` (default 30), optional `report_vault_roots` (Markdown/text notes scanned for links and IDs), and optional `report_pins_path` / `report_pins_url` (accepting `"pins"` and `"saved"` lists) or `report_saved_path` / `report_saved_url`. Git-tracked reports, pinned reports, saved reports, vault-linked reports, and their sibling files are kept. If a configured pin or saved file, URL, or vault root is missing or fails to load, report retention fails closed and deletes nothing.
- **Site policy module.** A workstation can optionally install a local module at `~/.local/lib/file_sweep_site.py` (or `site_module` / `FILE_SWEEP_SITE_MODULE`) for `file-sweep site`.

</details>

<details>
<summary><b>Security</b></summary>

- Every deletion enforces root containment, symlink and intermediate-symlink rejection, live-symlink protection, mount detection, and `/proc` busy-process checks both at scan time and immediately before removal.
- Configured pin stores, note vaults, and Git tracking checks fail closed on errors.
- External cleanup hooks run only on unscoped `file-sweep clean` (never during `--under`, `audit`, `scan`, or `report`). Only configure commands you trust.
- State files (`ledger.db` in SQLite WAL mode, cached inventories, HTML reports) are stored in a `0700` state directory; inventories and HTML reports use atomic file replacement.

</details>

## Develop

```sh
python3 -m unittest discover -s tests
fleet gate run --tier pre-submit            # ruff, mypy, ast-grep rules, test-guard, sim-check
python3 -B -m tests.sim_cleanup_engine --seed 1
scripts/install-release                     # after landing: build releases/<sha>, check the live config, switch current
```

## License

[MIT](LICENSE)
