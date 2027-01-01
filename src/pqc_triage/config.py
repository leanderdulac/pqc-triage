"""Runtime configuration from environment variables and CLI flags."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _env(*names: str, default: str | None = None) -> str | None:
    for name in names:
        value = os.environ.get(name)
        if value is not None and value.strip() != "":
            return value.strip()
    return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw)


def _env_float(name: str) -> float | None:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return None
    return float(raw)


@dataclass
class Settings:
    backend: str
    base_url: str | None
    api_key: str | None
    model: str | None
    batch_size: int
    concurrency: int
    timeout: float
    cache_dir: str | None
    input_usd_per_million: float | None
    output_usd_per_million: float | None
    max_retries: int = 2

    @classmethod
    def from_env(
        cls,
        *,
        backend: str = "auto",
        cache_dir: str | None = None,
        no_cache: bool = False,
    ) -> Settings:
        resolved_backend = backend
        api_key = _env("PQC_TRIAGE_API_KEY", "OPENAI_API_KEY")
        base_url = _env("PQC_TRIAGE_BASE_URL", "OPENAI_BASE_URL")
        model = _env("PQC_TRIAGE_MODEL", "OPENAI_MODEL")
        if resolved_backend == "auto":
            resolved_backend = "openai" if api_key and base_url and model else "mock"
        default_cache = _env("PQC_TRIAGE_CACHE_DIR", default=".pqc-triage-cache")
        cache = None if no_cache else (cache_dir or default_cache)
        return cls(
            backend=resolved_backend,
            base_url=base_url.rstrip("/") if base_url else None,
            api_key=api_key,
            model=model or ("mock-heuristic" if resolved_backend == "mock" else None),
            batch_size=max(1, _env_int("PQC_TRIAGE_BATCH_SIZE", 8)),
            concurrency=max(1, _env_int("PQC_TRIAGE_CONCURRENCY", 4)),
            timeout=float(_env("PQC_TRIAGE_TIMEOUT", default="60") or 60),
            cache_dir=cache,
            input_usd_per_million=_env_float("PQC_TRIAGE_INPUT_USD_PER_MILLION"),
            output_usd_per_million=_env_float("PQC_TRIAGE_OUTPUT_USD_PER_MILLION"),
        )

    def require_openai(self) -> None:
        missing = [
            name
            for name, value in (
                ("PQC_TRIAGE_BASE_URL", self.base_url),
                ("PQC_TRIAGE_API_KEY", self.api_key),
                ("PQC_TRIAGE_MODEL", self.model),
            )
            if not value
        ]
        if missing:
            joined = ", ".join(missing)
            raise SystemExit(
                "OpenAI-compatible backend requires environment variables: "
                f"{joined}. See README for Inference.net setup."
            )
