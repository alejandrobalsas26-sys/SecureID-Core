"""Canonical JSON shared by row hashing, checkpoint signing and the anchor file."""
from __future__ import annotations

import json
from typing import Any


def canonical(fields: dict[str, Any]) -> str:
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
