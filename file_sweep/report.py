"""Self-contained HTML storage reports. Body and table cells accept trusted HTML."""

from __future__ import annotations

import os
from datetime import datetime
from html import escape
from importlib.resources import files
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any
from urllib.parse import quote

from .adapters.inventory import path_times
from .domain.report import DATE_FIELDS, cleanup_priorities, select_ssd_rankings

__all__ = [
    "DATE_FIELDS",
    "cleanup_priorities",
    "details",
    "e",
    "gb",
    "link",
    "render_cleanup",
    "scan_report_body",
    "ssd_ranking_section",
    "ssd_rankings",
    "stamp",
    "table",
    "write_report",
]


def e(value: Any) -> str:
    return escape(str(value), quote=True)


def gb(value: int | float | None) -> str:
    return "Unmeasured" if value is None else f"{value / 1e9:,.2f} GB"


def stamp(value: float | None) -> str:
    return (
        datetime.fromtimestamp(value).astimezone().strftime("%b %d, %Y · %H:%M:%S %Z") if value is not None else "Not measured"
    )


def link(path: str | Path, label: str | None = None) -> str:
    return f'<a href="{quote(os.fsencode(path), safe="/")}">{e(label or path)}</a>'


def table(headers: list[str], rows: list[list[str]], cls: str = "") -> str:
    attr = f' class="{e(cls)}"' if cls else ""
    headings = "".join(f"<th>{e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table{attr}><thead><tr>{headings}</tr></thead><tbody>{body}</tbody></table></div>'


def details(title: str, body: str) -> str:
    return f"<details><summary>{e(title)}</summary>{body}</details>"


def write_report(
    output: str | Path,
    *,
    title: str,
    updated: float,
    links: list[tuple[str, str]],
    body: str,
) -> None:
    """Publish a complete self-contained HTML document atomically."""
    dest = Path(output)
    resources = files(__package__)
    css = resources.joinpath("storage_view.css").read_text(encoding="utf-8")
    script = resources.joinpath("storage_view.js").read_text(encoding="utf-8")
    nav = "".join(f'<a href="{e(href)}">{e(label)}</a>' for href, label in links)
    document = (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{e(title)}</title><link rel="icon" href="data:,"><style>{css}</style>'
        f'</head><body><header><h1>{e(title)}</h1><p class="meta">Updated {e(stamp(updated))}</p></header>'
        f'<nav class="tabs" aria-label="Sections">{nav}</nav><main>{body}</main>'
        f"<script>{script}</script></body></html>\n"
    )
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        errors="backslashreplace",
        dir=dest.parent,
        delete_on_close=False,
    ) as handle:
        handle.write(document)
        handle.close()
        os.replace(handle.name, dest)


def ssd_rankings(
    rows: dict[str, dict[str, Any]],
    snapshot: dict[str, Any],
    settings: dict[str, Any],
    active_swap: list[dict[str, Any]],
) -> dict[str, Any]:
    return select_ssd_rankings(
        rows,
        snapshot,
        settings,
        active_swap,
        home=Path.home(),
        read_times=path_times,
        format_stamp=stamp,
    )


def ssd_ranking_section(data: dict[str, Any]) -> str:
    home = Path.home()

    def label(path: str, root: Path) -> str:
        item = Path(path)
        return ("~/" if root == home else "") + str(item.relative_to(root)) if item.is_relative_to(root) else path

    def ranking(title: str, rows: list[dict[str, Any]], root: Path = home, show_branch: bool = False) -> str:
        if not rows:
            return ""
        return (
            "<h4>"
            + e(title)
            + "</h4>"
            + table(
                ["Path", "Reported size", "Created", "Modified", "Accessed"] + (["Git branch"] if show_branch else []),
                [
                    [
                        link(r["path"], label(r["path"], root))
                        + (" · Active swap · " + gb(r.get("swap_used")) + " in use" if r.get("active_swap") else ""),
                        gb(r["bytes"]),
                        *map(e, r["dates"]),
                    ]
                    + ([e(r.get("branch") or "Unknown")] if show_branch else [])
                    for r in rows
                ],
                "data",
            )
        )

    content = (
        '<p class="meta">Saved scan '
        + e(stamp(data["measured_at"]))
        + f" · {e(data['read_errors'])} read errors · Reported sizes can include shared data. "
        "Folder totals include descendants. Dates describe each file or directory at report time.</p>"
    )
    content += ranking("Largest folder groups", data["overview"])
    content += ranking("Largest files", data["files"])
    if any(row.get("active_swap") for row in data["files"]):
        content += (
            '<p class="meta">Active disk swap reserves fixed space. Its file access date does not measure kernel swap use.</p>'
        )
    for group in data["groups"]:
        path = Path(group["path"])
        tables = ranking(
            "Child folders",
            group["directories"],
            path,
            show_branch=path.name == ".worktrees",
        )
        tables += ranking("Largest files", group["files"], path)
        folder = group["folder"]
        folders, files_count = len(group["directories"]), len(group["files"])
        count = f"{folders} folder{'s' if folders != 1 else ''} · {files_count} file{'s' if files_count != 1 else ''} shown"
        stats = (gb(folder["bytes"]) + " · " if folder else "") + count
        content += (
            '<details class="ssd-group panel"><summary><span class="group-path">'
            + e(label(str(path), home))
            + '</span><span class="group-stats">'
            + e(stats)
            + '</span></summary><div class="group-content">'
        )
        if folder:
            dates = " · ".join(
                f"{key} {value}" for key, value in zip(("Created", "Modified", "Accessed"), folder["dates"], strict=True)
            )
            content += '<p class="meta">' + link(path, "Open folder") + " · " + e(dates) + "</p>"
        content += (tables or "<p>No entries in the saved scan.</p>") + "</div></details>"
    return content


def render_cleanup(data: dict[str, Any]) -> str:
    def cleanup_stamp(value: float | None) -> str:
        if value is None:
            return "Unknown"
        return datetime.fromtimestamp(value).astimezone().strftime("%b %d, %Y · %H:%M %Z")

    check = f"Live cleanup check {cleanup_stamp(data['checked_at'])}. " if data.get("checked_at") is not None else ""
    html = [
        '<section id="cleanup-priorities" class="cleanup-priorities"><h2>Cleanup priorities</h2>',
        f'<p class="meta">{check}Reported sizes are estimates.</p>',
        '<div class="cleanup-tiers">',
    ]
    for level in data["tiers"]:
        number = level["tier"]
        html.append(f'<section class="panel cleanup-tier"><h3>Tier {e(number)} · {e(level["title"])}</h3>')
        if not level["items"]:
            message = "Live cleanup check unavailable." if number == 1 and not data["audit_available"] else "No candidates."
            html.append(f'<p class="meta">{message}</p>')
        for item in level["items"]:
            path = Path(item["path"])
            path_line = ""
            dates = ""
            if item["size_basis"] != "Docker estimate" and path.is_absolute():
                home = Path.home()
                label = "~/" + str(path.relative_to(home)) if path.is_relative_to(home) else str(path)
                path_line = f'<p><a href="{e(path.as_uri())}">{e(label)}</a></p>'
                times = item.get("timestamps") or {}
                dates = " · ".join(f"{key.capitalize()} {cleanup_stamp(times.get(key))}" for key in DATE_FIELDS)
            evidence = " · ".join(value for value in (item["size_basis"], dates) if value)
            html.append(
                '<article class="cleanup-candidate"><div class="section-title">'
                f"<strong>{escape(item['title'])}</strong><strong>{gb(item['bytes'])}</strong></div>"
                + path_line
                + f"<p>{escape(item['explanation'])}</p>"
                f'<p class="meta">{escape(evidence)}</p></article>'
            )
        html.append("</section>")
    return "".join(html) + "</div></section>"


def scan_report_body(data: dict[str, Any], priorities: dict[str, Any]) -> str:
    sizes = data["inventory"]
    body = (
        '<section id="overview" class="section first"><h2>Disk usage</h2>'
        f"<p>{gb(data['disk']['free'])} free on the filesystem containing {e(sizes['root'])}.</p>"
        f'<p class="meta">Inventory measured {e(stamp(sizes["measured_at"]))}. '
        f"Folder totals include their children. Read errors: {e(sizes['error_count'])}.</p>"
    )
    for group in ("folders", "files"):
        cells = []
        for size, path in sizes[group]:
            times = sizes["timestamps"].get(path, {})
            cells.append([link(path), f"{size:,}", *(e(stamp(times.get(k))) for k in DATE_FIELDS)])
        body += f"<h3>Largest {group}</h3>"
        body += (
            table(
                ["Path", "Allocated bytes", "Created", "Modified", "Accessed"],
                cells,
                "data",
            )
            if cells
            else "<p>No entries above the inventory threshold.</p>"
        )
    errors = sizes["errors"] + data["audit"]["errors"]
    if errors:
        body += details(
            "Read errors",
            "<ul>" + "".join(f"<li>{e(err)}</li>" for err in errors) + "</ul>",
        )
    audit = data["audit"]
    roots = ", ".join(audit["roots"]) or "None configured"
    body += (
        f"<h3>Cleanup audit</h3><p>Repository roots: {e(roots)}</p>"
        f"<p>{audit['candidates']} candidates · {gb(audit['reclaimable_exclusive_bytes'])} "
        f"estimated exclusive space · {audit['unknown_reclaimable_candidates']} with unknown reclaimable size.</p>"
    )
    return body + "</section>" + render_cleanup(priorities)
