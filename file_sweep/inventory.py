"""Bounded disk usage rankings for a single directory and filesystem."""

from __future__ import annotations

from .adapters.inventory import build_inventory as inventory
from .adapters.inventory import path_times, time_label

__all__ = ["inventory", "path_times", "time_label"]
