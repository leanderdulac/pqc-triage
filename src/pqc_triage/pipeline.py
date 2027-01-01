"""High-level library entry points."""

from __future__ import annotations

from pathlib import Path

from pqc_triage._version import __version__
from pqc_triage.cache import ClassificationCache
from pqc_triage.classify import classify_findings
from pqc_triage.config import Settings
from pqc_triage.i18n import normalize_language, t
from pqc_triage.ingest import load_findings
from pqc_triage.llm import ChatBackend, MockBackend, OpenAICompatBackend
from pqc_triage.models import Finding, TriageReport
from pqc_triage.scan import scan_path


def build_backend(settings: Settings) -> ChatBackend:
    if settings.backend == "mock":
        return MockBackend()
    if settings.backend == "openai":
        settings.require_openai()
        assert settings.base_url and settings.api_key and settings.model
        return OpenAICompatBackend(
            base_url=settings.base_url,
            api_key=settings.api_key,
            model=settings.model,
            timeout=settings.timeout,
        )
    raise SystemExit(f"unknown backend: {settings.backend}. Use mock, openai, or auto.")


def triage_findings(
    findings: list[Finding],
    *,
    settings: Settings,
    language: str = "en",
    backend: ChatBackend | None = None,
) -> TriageReport:
    lang = normalize_language(language)
    chat = backend or build_backend(settings)
    cache = ClassificationCache(settings.cache_dir)
    triaged, usage = classify_findings(
        findings,
        chat,
        cache=cache,
        batch_size=settings.batch_size,
        concurrency=settings.concurrency,
        max_retries=settings.max_retries,
        input_usd_per_million=settings.input_usd_per_million,
        output_usd_per_million=settings.output_usd_per_million,
    )
    return TriageReport(
        version=__version__,
        language=lang,
        backend=chat.name,
        model=chat.model,
        findings=triaged,
        usage=usage,
        disclaimer=t(lang, "disclaimer"),
    )


def triage_path(
    path: str | Path,
    *,
    settings: Settings,
    language: str = "en",
    backend: ChatBackend | None = None,
) -> TriageReport:
    findings = scan_path(path)
    return triage_findings(findings, settings=settings, language=language, backend=backend)


def triage_file(
    path: str | Path,
    *,
    settings: Settings,
    language: str = "en",
    backend: ChatBackend | None = None,
) -> TriageReport:
    findings = load_findings(path)
    return triage_findings(findings, settings=settings, language=language, backend=backend)
