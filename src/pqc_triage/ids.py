"""Stable identifiers and content hashes."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def finding_id(file: str, line: int, rule: str | None, snippet: str) -> str:
    payload = f"{file}:{line}:{rule or ''}:{snippet.strip()}"
    return sha256_text(payload)[:16]


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
