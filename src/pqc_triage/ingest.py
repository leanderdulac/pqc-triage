"""Load findings from generic JSON/JSONL or CycloneDX CBOM."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pqc_triage.ids import finding_id
from pqc_triage.models import Finding

FILE_KEYS = ("file", "path", "filename", "filepath", "location")
LINE_KEYS = ("line", "line_number", "lineno", "start_line", "startLine")
SNIPPET_KEYS = ("snippet", "code", "match", "text", "content")
CONTEXT_KEYS = ("context", "surrounding", "surrounding_code", "excerpt")
RULE_KEYS = ("rule", "rule_id", "check", "algorithm", "name")


class IngestError(ValueError):
    """Raised when an input file cannot be parsed as findings."""


def load_findings(path: str | Path) -> list[Finding]:
    target = Path(path)
    if not target.is_file():
        raise IngestError(f"findings file not found: {target}")
    raw = target.read_text(encoding="utf-8")
    suffix = target.suffix.lower()
    if suffix == ".jsonl":
        records = _parse_jsonl(raw)
        return [_coerce_finding(item, source="jsonl") for item in records]
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise IngestError(f"invalid JSON in {target}: {exc}") from exc
    if _looks_like_cbom(payload):
        return findings_from_cbom(payload)
    records = _extract_records(payload)
    return [_coerce_finding(item, source="json") for item in records]


def findings_from_cbom(payload: dict[str, Any]) -> list[Finding]:
    components = payload.get("components") or []
    if not isinstance(components, list):
        raise IngestError("CycloneDX CBOM 'components' must be a list")
    findings: list[Finding] = []
    for component in components:
        if not isinstance(component, dict):
            continue
        if not _is_crypto_component(component):
            continue
        findings.extend(_cbom_component_to_findings(component))
    return findings


def _parse_jsonl(raw: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for index, line in enumerate(raw.splitlines(), start=1):
        text = line.strip()
        if not text:
            continue
        try:
            item = json.loads(text)
        except json.JSONDecodeError as exc:
            raise IngestError(f"invalid JSONL on line {index}: {exc}") from exc
        if not isinstance(item, dict):
            raise IngestError(f"JSONL line {index} must be an object")
        records.append(item)
    return records


def _extract_records(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        records = payload
    elif isinstance(payload, dict):
        for key in ("findings", "results", "items", "issues"):
            if isinstance(payload.get(key), list):
                records = payload[key]
                break
        else:
            records = [payload]
    else:
        raise IngestError("JSON findings must be a list or an object")
    out: list[dict[str, Any]] = []
    for item in records:
        if not isinstance(item, dict):
            raise IngestError("each finding must be a JSON object")
        out.append(item)
    return out


def _looks_like_cbom(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    bom_format = str(payload.get("bomFormat") or payload.get("bom_format") or "")
    if bom_format.lower() == "cyclonedx":
        return True
    components = payload.get("components")
    if not isinstance(components, list):
        return False
    return any(isinstance(item, dict) and _is_crypto_component(item) for item in components)


def _is_crypto_component(component: dict[str, Any]) -> bool:
    ctype = str(component.get("type") or "").lower()
    if ctype in {"cryptographic-asset", "crypto", "cryptographic"}:
        return True
    return "cryptoProperties" in component or "crypto_properties" in component


def _cbom_component_to_findings(component: dict[str, Any]) -> list[Finding]:
    name = str(component.get("name") or component.get("bom-ref") or "unknown")
    props = component.get("cryptoProperties") or component.get("crypto_properties") or {}
    algorithm = {}
    if isinstance(props, dict):
        algorithm = props.get("algorithmProperties") or props.get("algorithm_properties") or {}
    primitive = name
    parameter = None
    if isinstance(algorithm, dict):
        primitive = str(algorithm.get("algorithmFamily") or algorithm.get("primitive") or name)
        parameter = algorithm.get("parameterSetIdentifier") or algorithm.get("parameter_set")
    snippet = name if parameter is None else f"{name} ({parameter})"
    occurrences = _cbom_occurrences(component)
    if not occurrences:
        occurrences = [("unknown", 1)]
    findings: list[Finding] = []
    for file, line in occurrences:
        findings.append(
            Finding(
                id=finding_id(file, line, name, snippet),
                file=file,
                line=max(1, line),
                rule=name,
                snippet=snippet,
                context=_cbom_context(component, props),
                source="cbom",
                extra={"component": name, "primitive": primitive, "parameter": parameter},
            )
        )
    return findings


def _cbom_occurrences(component: dict[str, Any]) -> list[tuple[str, int]]:
    evidence = component.get("evidence") or {}
    occurrences = []
    if isinstance(evidence, dict):
        occurrences = evidence.get("occurrences") or []
    found: list[tuple[str, int]] = []
    if isinstance(occurrences, list):
        for item in occurrences:
            if not isinstance(item, dict):
                continue
            location = str(item.get("location") or item.get("file") or "unknown")
            line = _as_int(item.get("line") or item.get("line_number"), default=1)
            found.append((location, line))
    return found


def _cbom_context(component: dict[str, Any], props: Any) -> str:
    parts = [
        f"CBOM component: {component.get('name')}",
        f"type: {component.get('type')}",
    ]
    if isinstance(props, dict) and props:
        parts.append(f"cryptoProperties: {json.dumps(props, ensure_ascii=False)}")
    description = component.get("description")
    if description:
        parts.append(str(description))
    return "\n".join(parts)


def _coerce_finding(item: dict[str, Any], source: str) -> Finding:
    file = _first_str(item, FILE_KEYS) or "unknown"
    line = _as_int(_first_value(item, LINE_KEYS), default=1)
    snippet = _first_str(item, SNIPPET_KEYS) or ""
    context = _first_str(item, CONTEXT_KEYS) or snippet
    rule = _first_str(item, RULE_KEYS)
    language = item.get("language")
    identifier = item.get("finding_id") or item.get("uid") or item.get("id")
    if not identifier:
        identifier = finding_id(file, line, rule, snippet)
    extra = {
        key: value
        for key, value in item.items()
        if key
        not in {
            *FILE_KEYS,
            *LINE_KEYS,
            *SNIPPET_KEYS,
            *CONTEXT_KEYS,
            *RULE_KEYS,
            "language",
            "finding_id",
            "uid",
            "id",
            "column",
            "source",
        }
    }
    return Finding(
        id=str(identifier),
        file=file,
        line=max(1, line),
        column=_as_optional_int(item.get("column")),
        rule=rule,
        snippet=snippet,
        context=context,
        language=str(language) if language else None,
        source=str(item.get("source") or source),
        extra=extra,
    )


def _first_value(item: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in item and item[key] not in (None, ""):
            return item[key]
    return None


def _first_str(item: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    value = _first_value(item, keys)
    if value is None:
        return None
    return str(value)


def _as_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_optional_int(value: Any) -> int | None:
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
