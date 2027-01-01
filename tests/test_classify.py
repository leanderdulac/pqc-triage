import json
from pathlib import Path

from pqc_triage.cache import ClassificationCache
from pqc_triage.classify import classify_findings
from pqc_triage.ingest import load_findings
from pqc_triage.llm import MockBackend, ScriptedBackend
from pqc_triage.models import Classification


def _valid_result(finding_id: str) -> dict:
    return {
        "finding_id": finding_id,
        "is_real_usage": True,
        "usage_kind": "usage",
        "mention_reason": None,
        "primitive": "RSA",
        "parameters": {"key_bits": 2048},
        "quantum_impact": "shor_broken",
        "role": "signature",
        "migration": "ML-DSA",
        "confidence": 0.9,
        "rationale": "The snippet generates an RSA private key.",
    }


def test_mock_backend_classifies_usage_and_docs(fixtures_dir: Path, tmp_path: Path) -> None:
    findings = load_findings(fixtures_dir / "findings.json")
    cache = ClassificationCache(tmp_path / "cache")
    results, usage = classify_findings(
        findings,
        MockBackend(),
        cache=cache,
        batch_size=8,
        concurrency=2,
        max_retries=2,
    )
    by_id = {item.finding.id: item.classification for item in results}
    assert by_id["json-rsa-usage"].is_real_usage is True
    assert by_id["json-rsa-usage"].quantum_impact.value == "shor_broken"
    assert by_id["json-rsa-docs"].usage_kind.value == "mention"
    assert by_id["json-rsa-docs"].mention_reason.value == "documentation"
    assert by_id["json-aes128"].quantum_impact.value == "grover_affected"
    assert usage.llm_calls >= 1
    assert usage.total_tokens > 0


def test_retry_on_malformed_output(fixtures_dir: Path, tmp_path: Path) -> None:
    findings = load_findings(fixtures_dir / "findings.json")[:1]
    finding_id = findings[0].id
    backend = ScriptedBackend(
        [
            "this is not json",
            json.dumps({"results": [_valid_result(finding_id)]}),
        ]
    )
    results, usage = classify_findings(
        findings,
        backend,
        cache=ClassificationCache(tmp_path / "cache"),
        batch_size=8,
        concurrency=1,
        max_retries=2,
    )
    assert backend.calls == 2
    assert usage.llm_calls == 2
    assert results[0].error is None
    assert results[0].classification.migration == "ML-DSA"


def test_cache_avoids_second_llm_call(fixtures_dir: Path, tmp_path: Path) -> None:
    findings = load_findings(fixtures_dir / "findings.json")
    cache = ClassificationCache(tmp_path / "cache")
    backend = MockBackend()
    first, usage_first = classify_findings(
        findings, backend, cache=cache, batch_size=8, concurrency=1, max_retries=1
    )
    second, usage_second = classify_findings(
        findings, backend, cache=cache, batch_size=8, concurrency=1, max_retries=1
    )
    assert usage_first.llm_calls >= 1
    assert usage_second.llm_calls == 0
    assert usage_second.cached_findings == len(findings)
    assert all(item.from_cache for item in second)
    assert first[0].classification.primitive == second[0].classification.primitive


def test_schema_rejects_invalid_confidence() -> None:
    payload = _valid_result("abc")
    payload["confidence"] = 1.5
    try:
        Classification.model_validate(payload)
    except Exception:
        return
    raise AssertionError("expected validation error")
