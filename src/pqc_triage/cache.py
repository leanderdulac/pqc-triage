"""On-disk classification cache keyed by content hash."""

from __future__ import annotations

import json
from pathlib import Path

from pqc_triage.ids import canonical_json, sha256_text
from pqc_triage.knowledge import PROMPT_VERSION
from pqc_triage.models import Classification, Finding


class ClassificationCache:
    def __init__(self, directory: str | Path | None) -> None:
        self.directory = Path(directory) if directory else None
        if self.directory:
            self.directory.mkdir(parents=True, exist_ok=True)

    @property
    def enabled(self) -> bool:
        return self.directory is not None

    def key_for(self, finding: Finding, *, model: str, backend: str) -> str:
        payload = {
            "prompt_version": PROMPT_VERSION,
            "backend": backend,
            "model": model,
            "file": finding.file,
            "line": finding.line,
            "rule": finding.rule,
            "snippet": finding.snippet,
            "context": finding.context,
        }
        return sha256_text(canonical_json(payload))

    def get(self, key: str) -> Classification | None:
        if not self.directory:
            return None
        path = self.directory / f"{key}.json"
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return Classification.model_validate(data)
        except (OSError, json.JSONDecodeError, ValueError):
            return None

    def put(self, key: str, classification: Classification) -> None:
        if not self.directory:
            return
        path = self.directory / f"{key}.json"
        path.write_text(
            classification.model_dump_json(indent=2),
            encoding="utf-8",
        )
