"""Canonical serialization helpers for analyzer artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def dump_artifact(obj: Any) -> bytes:
    """Serialize an artifact as canonical UTF-8 JSON with one final newline."""
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def write_artifact(obj: Any, path: str | Path) -> None:
    Path(path).write_bytes(dump_artifact(obj))
