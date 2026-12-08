"""Fail-closed report pin store reading a local JSON file and/or opt-in HTTP(S) endpoint."""

from __future__ import annotations

import contextlib
import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from ..domain.types import PinSnapshot, PinStoreError


def parse_pins_payload(data: Any) -> tuple[set[str], set[Path]]:
    ids: set[str] = set()
    paths: set[Path] = set()
    if isinstance(data, dict):
        if "pins" not in data:
            raise PinStoreError("pins JSON object must contain a 'pins' key")
        items = data["pins"]
    elif isinstance(data, list):
        items = data
    else:
        raise PinStoreError("pins payload must be a JSON list or an object containing 'pins'")
    if not isinstance(items, list):
        raise PinStoreError("pins field must be a JSON array")

    for item in items:
        if isinstance(item, str) and item.strip():
            ids.add(item.strip().lower())
            continue
        if not isinstance(item, dict):
            continue
        pin_id = str(item.get("id", "")).strip().lower()
        if pin_id:
            ids.add(pin_id)
        abs_raw = str(item.get("abs_path", "")).strip()
        if abs_raw:
            with contextlib.suppress(OSError):
                paths.add(Path(abs_raw).expanduser().resolve(strict=False))
    return ids, paths


class FileAndHttpPinStore:
    """Loads pinned report IDs/paths; fails closed when configured sources are missing or error."""

    def load_pins(self, pins_path: Path | None, pins_url: str | None) -> PinSnapshot:
        ids: set[str] = set()
        paths: set[Path] = set()

        if pins_path is not None:
            expanded = pins_path.expanduser()
            if not expanded.is_file():
                raise PinStoreError(f"configured pins file is missing or unreadable: {expanded}")
            try:
                raw = json.loads(expanded.read_text(encoding="utf-8"))
                file_ids, file_paths = parse_pins_payload(raw)
            except PinStoreError:
                raise
            except (OSError, ValueError) as exc:
                raise PinStoreError(f"failed to load pins file {expanded}: {exc}") from exc
            ids.update(file_ids)
            paths.update(file_paths)

        if pins_url:
            scheme = urllib.parse.urlsplit(pins_url).scheme.lower()
            if scheme not in ("http", "https"):
                raise PinStoreError(f"pins URL must use http or https scheme, got {scheme!r}")
            try:
                req = urllib.request.Request(
                    pins_url,
                    headers={"Accept": "application/json", "User-Agent": "file-sweep/1"},
                )
                with urllib.request.urlopen(req, timeout=2.0) as resp:
                    if resp.status != 200:
                        raise PinStoreError(f"pins endpoint returned HTTP {resp.status}")
                    raw = json.loads(resp.read().decode("utf-8"))
                    api_ids, api_paths = parse_pins_payload(raw)
            except PinStoreError:
                raise
            except urllib.error.HTTPError as exc:
                code = exc.code
                exc.close()
                raise PinStoreError(f"pins endpoint returned HTTP {code}") from None
            except (OSError, ValueError, urllib.error.URLError) as exc:
                raise PinStoreError(f"failed to fetch pins from {pins_url}: {exc}") from exc
            ids.update(api_ids)
            paths.update(api_paths)

        return PinSnapshot(ids=frozenset(ids), paths=frozenset(paths))
