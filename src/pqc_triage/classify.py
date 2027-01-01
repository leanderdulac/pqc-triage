"""LLM classification with JSON validation, retries, batching, and caching."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from pydantic import ValidationError

from pqc_triage.cache import ClassificationCache
from pqc_triage.knowledge import PUBLIC_KNOWLEDGE
from pqc_triage.llm import ChatBackend, ChatResult
from pqc_triage.models import Classification, Finding, TokenUsage, TriagedFinding

SYSTEM_PROMPT = f"""
You triage cryptographic findings for post-quantum migration planning.
Classify each finding independently. Reply with JSON only.

{PUBLIC_KNOWLEDGE}

Output schema:
{{
  "results": [
    {{
      "finding_id": "string, must match the input id",
      "is_real_usage": true,
      "usage_kind": "usage | mention | uncertain",
      "mention_reason": "comment|documentation|test|string_literal|dead_code|other|null",
      "primitive": "RSA, ECDSA, ML-KEM, AES-128, ...",
      "parameters": {{}},
      "quantum_impact": "shor_broken|grover_affected|classically_weak|not_applicable|unknown",
      "role": "key_exchange | signature | encryption | hashing | certificate | mac | kdf | other",
      "migration": "short migration direction such as ML-KEM, ML-DSA, SLH-DSA, hybrid, AES-256",
      "confidence": 0.0,
      "rationale": "one or two sentences"
    }}
  ]
}}
""".strip()


class ClassificationError(RuntimeError):
    """Raised when the model output cannot be validated after retries."""


def classify_findings(
    findings: list[Finding],
    backend: ChatBackend,
    *,
    cache: ClassificationCache,
    batch_size: int,
    concurrency: int,
    max_retries: int,
    input_usd_per_million: float | None = None,
    output_usd_per_million: float | None = None,
) -> tuple[list[TriagedFinding], TokenUsage]:
    usage = TokenUsage()
    cached: dict[str, TriagedFinding] = {}
    pending: list[Finding] = []

    for finding in findings:
        key = cache.key_for(finding, model=backend.model, backend=backend.name)
        hit = cache.get(key)
        if hit is not None:
            cached[finding.id] = TriagedFinding(
                finding=finding, classification=hit, from_cache=True
            )
            usage.cached_findings += 1
        else:
            pending.append(finding)

    batches = [pending[i : i + batch_size] for i in range(0, len(pending), batch_size)]
    classified: dict[str, TriagedFinding] = dict(cached)

    if batches:
        workers = min(concurrency, len(batches))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(
                    _classify_batch,
                    batch,
                    backend,
                    cache,
                    max_retries,
                ): batch
                for batch in batches
            }
            for future in as_completed(futures):
                batch_results, batch_usage = future.result()
                usage.llm_calls += batch_usage.llm_calls
                usage.prompt_tokens += batch_usage.prompt_tokens
                usage.completion_tokens += batch_usage.completion_tokens
                usage.total_tokens += batch_usage.total_tokens
                for item in batch_results:
                    classified[item.finding.id] = item

    usage.estimated_cost_usd = _estimate_cost(
        usage, input_usd_per_million, output_usd_per_million
    )
    ordered = [classified[finding.id] for finding in findings]
    return ordered, usage


def _classify_batch(
    batch: list[Finding],
    backend: ChatBackend,
    cache: ClassificationCache,
    max_retries: int,
) -> tuple[list[TriagedFinding], TokenUsage]:
    usage = TokenUsage()
    messages = _build_messages(batch)
    last_error = "unknown classification error"
    parsed: dict[str, Classification] | None = None

    for attempt in range(max_retries + 1):
        try:
            result = backend.complete(messages)
        except Exception as exc:  # noqa: BLE001 - surface backend failures after retries
            last_error = str(exc)
            usage.llm_calls += 1
            messages = _retry_messages(batch, last_error)
            continue
        _add_usage(usage, result)
        try:
            parsed = _parse_results(result.content, batch)
            break
        except (ClassificationError, ValidationError, json.JSONDecodeError, ValueError) as exc:
            last_error = str(exc)
            if attempt < max_retries:
                messages = _retry_messages(batch, last_error, previous=result.content)

    results: list[TriagedFinding] = []
    for finding in batch:
        if parsed and finding.id in parsed:
            classification = parsed[finding.id]
            key = cache.key_for(finding, model=backend.model, backend=backend.name)
            cache.put(key, classification)
            results.append(TriagedFinding(finding=finding, classification=classification))
        else:
            results.append(
                TriagedFinding(
                    finding=finding,
                    classification=_fallback(finding, last_error),
                    error=last_error,
                )
            )
    return results, usage


def _build_messages(batch: list[Finding]) -> list[dict[str, str]]:
    payload = [_finding_payload(item) for item in batch]
    user = (
        "Classify every finding in FINDINGS_JSON. Return one result per finding_id.\n"
        f"FINDINGS_JSON:\n{json.dumps(payload, ensure_ascii=False)}"
    )
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user},
    ]


def _retry_messages(
    batch: list[Finding], error: str, previous: str | None = None
) -> list[dict[str, str]]:
    payload = [_finding_payload(item) for item in batch]
    repair = (
        "The previous reply was not valid JSON for the required schema.\n"
        f"Validation error: {error}\n"
    )
    if previous:
        repair += f"Previous reply:\n{previous[:4000]}\n"
    repair += (
        "Return corrected JSON only, with a results array covering every finding_id.\n"
        f"FINDINGS_JSON:\n{json.dumps(payload, ensure_ascii=False)}"
    )
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": repair},
    ]


def _finding_payload(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.id,
        "file": finding.file,
        "line": finding.line,
        "rule": finding.rule,
        "snippet": finding.snippet,
        "context": finding.context,
        "language": finding.language,
        "source": finding.source,
        "extra": finding.extra,
    }


def _parse_results(content: str, batch: list[Finding]) -> dict[str, Classification]:
    data = json.loads(_extract_json(content))
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict) and isinstance(data.get("results"), list):
        rows = data["results"]
    else:
        raise ClassificationError("JSON must be an object with a results array")
    expected = {item.id for item in batch}
    parsed: dict[str, Classification] = {}
    for row in rows:
        classification = Classification.model_validate(row)
        parsed[classification.finding_id] = classification
    missing = expected - set(parsed)
    if missing:
        raise ClassificationError(f"missing finding_id values: {sorted(missing)}")
    return parsed


def _extract_json(content: str) -> str:
    text = content.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        lines = [line for line in lines if not line.strip().startswith("```")]
        text = "\n".join(lines).strip()
    return text


def _fallback(finding: Finding, error: str) -> Classification:
    return Classification(
        finding_id=finding.id,
        is_real_usage=False,
        usage_kind="uncertain",
        mention_reason=None,
        primitive=finding.rule or "unknown",
        parameters={},
        quantum_impact="unknown",
        role="unknown",
        migration="review",
        confidence=0.0,
        rationale=f"Classification failed after retries: {error}",
    )


def _add_usage(usage: TokenUsage, result: ChatResult) -> None:
    usage.llm_calls += 1
    usage.prompt_tokens += result.prompt_tokens
    usage.completion_tokens += result.completion_tokens
    usage.total_tokens += result.total_tokens


def _estimate_cost(
    usage: TokenUsage,
    input_usd_per_million: float | None,
    output_usd_per_million: float | None,
) -> float | None:
    if input_usd_per_million is None and output_usd_per_million is None:
        return None
    input_rate = input_usd_per_million or 0.0
    output_rate = output_usd_per_million or 0.0
    cost = (usage.prompt_tokens / 1_000_000) * input_rate
    cost += (usage.completion_tokens / 1_000_000) * output_rate
    return round(cost, 8)
