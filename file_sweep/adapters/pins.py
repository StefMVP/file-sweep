"""Fail-closed report pin store reading a local JSON file and/or opt-in HTTP(S) endpoint."""

from __future__ import annotations

import contextlib
import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, assert_never

from ..domain.types import PinSnapshot, PinStoreError, ReportProtectionKind


def _extract_entries(items: Any, *, field_name: str) -> tuple[frozenset[str], frozenset[Path]]:
    if not isinstance(items, list):
        raise PinStoreError(f"{field_name} field must be a JSON array")
    ids: set[str] = set()
    paths: set[Path] = set()
    for item in items:
        if isinstance(item, str) and item.strip():
            ids.add(item.strip().lower())
            continue
        if not isinstance(item, dict):
            continue
        item_id = str(item.get("id", "")).strip().lower()
        if item_id:
            ids.add(item_id)
        abs_raw = str(item.get("abs_path", "")).strip()
        if abs_raw:
            with contextlib.suppress(OSError):
                paths.add(Path(abs_raw).expanduser().resolve(strict=False))
    return frozenset(ids), frozenset(paths)


def parse_protection_payload(
    data: Any,
    *,
    default_kind: ReportProtectionKind = ReportProtectionKind.PIN,
) -> PinSnapshot:
    pin_ids: frozenset[str] = frozenset()
    pin_paths: frozenset[Path] = frozenset()
    saved_ids: frozenset[str] = frozenset()
    saved_paths: frozenset[Path] = frozenset()
    if isinstance(data, dict):
        if ReportProtectionKind.PIN.value not in data and ReportProtectionKind.SAVED.value not in data:
            raise PinStoreError("report protection JSON object must contain a 'pins' or 'saved' key")
        if ReportProtectionKind.PIN.value in data:
            pin_ids, pin_paths = _extract_entries(data[ReportProtectionKind.PIN.value], field_name="pins")
        if ReportProtectionKind.SAVED.value in data:
            saved_ids, saved_paths = _extract_entries(data[ReportProtectionKind.SAVED.value], field_name="saved")
    elif isinstance(data, list):
        ids, paths = _extract_entries(data, field_name=default_kind.value)
        match default_kind:
            case ReportProtectionKind.PIN:
                pin_ids, pin_paths = ids, paths
            case ReportProtectionKind.SAVED:
                saved_ids, saved_paths = ids, paths
            case _ as unreachable:
                assert_never(unreachable)
    else:
        raise PinStoreError("report protection payload must be a JSON list or an object containing 'pins' or 'saved'")
    return PinSnapshot(ids=pin_ids, paths=pin_paths, saved_ids=saved_ids, saved_paths=saved_paths)


def parse_pins_payload(data: Any) -> tuple[set[str], set[Path]]:
    snap = parse_protection_payload(data, default_kind=ReportProtectionKind.PIN)
    return set(snap.ids | snap.saved_ids), set(snap.paths | snap.saved_paths)


def _load_file_payload(path: Path, *, label: str, default_kind: ReportProtectionKind) -> PinSnapshot:
    expanded = path.expanduser()
    if not expanded.is_file():
        raise PinStoreError(f"configured {label} file is missing or unreadable: {expanded}")
    try:
        raw = json.loads(expanded.read_text(encoding="utf-8"))
        return parse_protection_payload(raw, default_kind=default_kind)
    except PinStoreError:
        raise
    except (OSError, ValueError) as exc:
        raise PinStoreError(f"failed to load {label} file {expanded}: {exc}") from exc


def _load_url_payload(url: str, *, label: str, default_kind: ReportProtectionKind) -> PinSnapshot:
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise PinStoreError(f"{label} URL must use http or https scheme, got {scheme!r}")
    try:
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "file-sweep/1"},
        )
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            if resp.status != 200:
                raise PinStoreError(f"{label} endpoint returned HTTP {resp.status}")
            raw = json.loads(resp.read().decode("utf-8"))
            return parse_protection_payload(raw, default_kind=default_kind)
    except PinStoreError:
        raise
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        raise PinStoreError(f"{label} endpoint returned HTTP {code}") from None
    except (OSError, ValueError, urllib.error.URLError) as exc:
        raise PinStoreError(f"failed to fetch {label} from {url}: {exc}") from exc


class FileAndHttpPinStore:
    """Loads pinned and saved report IDs/paths; fails closed when configured sources are missing or error."""

    def load_pins(
        self,
        pins_path: Path | None,
        pins_url: str | None,
        *,
        saved_path: Path | None = None,
        saved_url: str | None = None,
    ) -> PinSnapshot:
        snap = PinSnapshot()
        if pins_path is not None:
            snap = snap.merge(_load_file_payload(pins_path, label="pins", default_kind=ReportProtectionKind.PIN))
        if pins_url:
            snap = snap.merge(_load_url_payload(pins_url, label="pins", default_kind=ReportProtectionKind.PIN))
        if saved_path is not None:
            snap = snap.merge(_load_file_payload(saved_path, label="saved reports", default_kind=ReportProtectionKind.SAVED))
        if saved_url:
            snap = snap.merge(_load_url_payload(saved_url, label="saved reports", default_kind=ReportProtectionKind.SAVED))
        return snap
