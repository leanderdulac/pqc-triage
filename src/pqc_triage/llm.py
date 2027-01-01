"""OpenAI-compatible Chat Completions client and offline mock backend."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from pqc_triage.models import Finding


@dataclass
class ChatResult:
    content: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


class ChatBackend(Protocol):
    name: str
    model: str

    def complete(self, messages: list[dict[str, str]]) -> ChatResult: ...


class OpenAICompatBackend:
    """Minimal Chat Completions client. No vendor SDK and no hard-coded keys."""

    name = "openai"

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str,
        timeout: float = 60.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self._client = client

    def complete(self, messages: list[dict[str, str]]) -> ChatResult:
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": 0,
            "response_format": {"type": "json_object"},
        }
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        url = f"{self.base_url}/chat/completions"
        if self._client is not None:
            response = self._client.post(url, headers=headers, json=payload)
        else:
            with httpx.Client(timeout=self.timeout) as client:
                response = client.post(url, headers=headers, json=payload)
        response.raise_for_status()
        data = response.json()
        content = _message_content(data)
        usage = data.get("usage") or {}
        prompt_tokens = int(usage.get("prompt_tokens") or 0)
        completion_tokens = int(usage.get("completion_tokens") or 0)
        total_tokens = int(usage.get("total_tokens") or (prompt_tokens + completion_tokens))
        return ChatResult(
            content=content,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
        )


class MockBackend:
    """Deterministic offline backend used by tests and local demos."""

    name = "mock"
    model = "mock-heuristic"

    def complete(self, messages: list[dict[str, str]]) -> ChatResult:
        findings = _findings_from_messages(messages)
        results = [_mock_classify(item) for item in findings]
        content = json.dumps({"results": results}, ensure_ascii=False)
        prompt_tokens = max(1, sum(len(m.get("content", "")) for m in messages) // 4)
        completion_tokens = max(1, len(content) // 4)
        return ChatResult(
            content=content,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=prompt_tokens + completion_tokens,
        )


class ScriptedBackend:
    """Test double that returns a queue of canned responses."""

    name = "scripted"
    model = "scripted"

    def __init__(self, responses: list[str | Exception]) -> None:
        self.responses = list(responses)
        self.calls = 0

    def complete(self, messages: list[dict[str, str]]) -> ChatResult:
        self.calls += 1
        if not self.responses:
            raise RuntimeError("scripted backend has no remaining responses")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return ChatResult(content=item, prompt_tokens=10, completion_tokens=20, total_tokens=30)


def _message_content(data: dict[str, Any]) -> str:
    choices = data.get("choices") or []
    if not choices:
        raise ValueError("chat completions response has no choices")
    message = choices[0].get("message") or {}
    content = message.get("content")
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, dict) and part.get("type") in {None, "text"}:
                parts.append(str(part.get("text") or ""))
            elif isinstance(part, str):
                parts.append(part)
        content = "".join(parts)
    if not isinstance(content, str) or not content.strip():
        raise ValueError("chat completions response has empty content")
    return content


def _findings_from_messages(messages: list[dict[str, str]]) -> list[dict[str, Any]]:
    blob = "\n".join(message.get("content", "") for message in messages)
    match = re.search(r"FINDINGS_JSON:\s*(\[.*\])\s*$", blob, re.S)
    if not match:
        match = re.search(r"(\[\s*\{.*\}\s*\])", blob, re.S)
    if not match:
        return []
    try:
        payload = json.loads(match.group(1))
    except json.JSONDecodeError:
        return []
    return payload if isinstance(payload, list) else []


def _mock_classify(item: dict[str, Any]) -> dict[str, Any]:
    finding = Finding.model_validate(
        {
            "id": item.get("id") or item.get("finding_id") or "unknown",
            "file": item.get("file") or "unknown",
            "line": int(item.get("line") or 1),
            "rule": item.get("rule"),
            "snippet": item.get("snippet") or "",
            "context": item.get("context") or "",
            "language": item.get("language"),
            "source": item.get("source") or "generic",
            "extra": item.get("extra") or {},
        }
    )
    snippet = finding.snippet.strip()
    text = f"{finding.rule or ''}\n{snippet}".lower()
    path = finding.file.lower()
    mention_reason = None
    extra = finding.extra or {}
    if extra.get("kind_hint") == "comment" or snippet.startswith(("#", "//", "/*", "*")):
        mention_reason = "comment"
    elif path.endswith((".md", ".rst", ".txt")) or "/docs/" in f"/{path}":
        mention_reason = "documentation"
    elif "/tests/" in f"/{path}" or path.startswith("tests/") or PathName(path).startswith("test_"):
        mention_reason = "test"
    elif re.search(r"\bif\s+(false|0)\b", finding.context.lower()):
        mention_reason = "dead_code"
    elif extra.get("kind_hint") == "string_literal":
        mention_reason = "string_literal"

    primitive, parameters, impact, role, migration = _guess_primitive(finding, text)
    is_mention = mention_reason is not None
    rationale = (
        f"Mock backend classified this as a {mention_reason} mention of {primitive}."
        if is_mention
        else f"Mock backend treated {primitive} as real usage with role {role}."
    )
    return {
        "finding_id": finding.id,
        "is_real_usage": not is_mention,
        "usage_kind": "mention" if is_mention else "usage",
        "mention_reason": mention_reason,
        "primitive": primitive,
        "parameters": parameters,
        "quantum_impact": impact,
        "role": role,
        "migration": migration,
        "confidence": 0.55 if is_mention else 0.7,
        "rationale": rationale,
    }


def PathName(path: str) -> str:
    return path.rsplit("/", 1)[-1]


RULE_GUESSES: dict[str, tuple[str, dict[str, Any], str, str, str]] = {
    "RSA": (
        "RSA",
        {},
        "shor_broken",
        "encryption",
        "ML-DSA for signatures or ML-KEM hybrid for key establishment",
    ),
    "ECDSA": ("ECDSA", {}, "shor_broken", "signature", "ML-DSA or SLH-DSA"),
    "ECDH": ("ECDH", {}, "shor_broken", "key_exchange", "hybrid ML-KEM"),
    "ED25519": ("Ed25519", {}, "shor_broken", "signature", "ML-DSA or SLH-DSA"),
    "X25519": ("X25519", {}, "shor_broken", "key_exchange", "hybrid ML-KEM"),
    "SECP256K1": ("secp256k1", {}, "shor_broken", "signature", "ML-DSA or SLH-DSA"),
    "P-256": ("P-256", {}, "shor_broken", "key_exchange", "hybrid ML-KEM"),
    "P-384": ("P-384", {}, "shor_broken", "key_exchange", "hybrid ML-KEM"),
    "DH": ("DH", {}, "shor_broken", "key_exchange", "hybrid ML-KEM"),
    "DSA": ("DSA", {}, "shor_broken", "signature", "ML-DSA or SLH-DSA"),
    "SHA-1": ("SHA-1", {}, "classically_weak", "hashing", "replace SHA-1 with SHA-384 or SHA-512"),
    "MD5": ("MD5", {}, "classically_weak", "hashing", "replace MD5 with SHA-384 or SHA-512"),
    "AES-128": ("AES-128", {"key_bits": 128}, "grover_affected", "encryption", "AES-256"),
    "AES": ("AES", {}, "grover_affected", "encryption", "confirm AES-256 for long-lived data"),
    "SHA-256": (
        "SHA-256",
        {},
        "grover_affected",
        "hashing",
        "SHA-384 or SHA-512 if a larger margin is required",
    ),
    "TLS": ("TLS", {}, "shor_broken", "key_exchange", "hybrid ML-KEM with TLS 1.3 planning"),
}


def _guess_primitive(
    finding: Finding, text: str
) -> tuple[str, dict[str, Any], str, str, str]:
    rule = (finding.rule or "").upper()
    if rule in RULE_GUESSES:
        primitive, parameters, impact, role, migration = RULE_GUESSES[rule]
        if rule == "RSA" and "sign" in text:
            role = "signature"
        if rule == "RSA" and "2048" in text:
            parameters = {"key_bits": 2048}
        return primitive, parameters, impact, role, migration
    blob = f"{rule} {text}"
    if "SHA-1" in rule or "sha-1" in blob or "sha1" in blob:
        return "SHA-1", {}, "classically_weak", "hashing", "replace SHA-1 with SHA-384 or SHA-512"
    if "MD5" in rule or re.search(r"\bmd5\b", blob):
        return "MD5", {}, "classically_weak", "hashing", "replace MD5 with SHA-384 or SHA-512"
    if "AES-128" in rule or "aes-128" in blob or "aes128" in blob:
        return "AES-128", {"key_bits": 128}, "grover_affected", "encryption", "AES-256"
    if "AES" in rule or re.search(r"\baes\b", blob):
        return "AES", {}, "grover_affected", "encryption", "confirm AES-256 for long-lived data"
    if "SHA-256" in rule or "sha-256" in blob or "sha256" in blob:
        return (
            "SHA-256",
            {},
            "grover_affected",
            "hashing",
            "SHA-384 or SHA-512 if a larger margin is required",
        )
    if "RSA" in rule or re.search(r"\brsa\b", blob):
        bits = 2048 if "2048" in blob else None
        params = {"key_bits": bits} if bits else {}
        role = "signature" if "sign" in blob else "encryption"
        return (
            "RSA",
            params,
            "shor_broken",
            role,
            "ML-DSA for signatures or ML-KEM hybrid for key establishment",
        )
    if "ECDSA" in rule or "ecdsa" in blob:
        return "ECDSA", {}, "shor_broken", "signature", "ML-DSA or SLH-DSA"
    if "ECDH" in rule or "ecdh" in blob or "x25519" in blob:
        return "ECDH", {}, "shor_broken", "key_exchange", "hybrid ML-KEM"
    if "ED25519" in rule or "ed25519" in blob:
        return "Ed25519", {}, "shor_broken", "signature", "ML-DSA or SLH-DSA"
    if "SECP256K1" in rule or "secp256k1" in blob:
        return "secp256k1", {}, "shor_broken", "signature", "ML-DSA or SLH-DSA"
    if "P-256" in rule or "p-256" in blob or "secp256r1" in blob:
        return "P-256", {}, "shor_broken", "key_exchange", "hybrid ML-KEM"
    if "P-384" in rule or "p-384" in blob:
        return "P-384", {}, "shor_broken", "key_exchange", "hybrid ML-KEM"
    if rule == "DH" or "diffie" in blob:
        return "DH", {}, "shor_broken", "key_exchange", "hybrid ML-KEM"
    if "TLS" in rule or "tls" in blob or "sslcontext" in blob:
        return "TLS", {}, "shor_broken", "key_exchange", "hybrid ML-KEM with TLS 1.3 planning"
    if "CERTIFICATE" in blob or "x509" in blob:
        return (
            finding.rule or "certificate",
            {},
            "shor_broken",
            "certificate",
            "ML-DSA certificates",
        )
    return finding.rule or "unknown", {}, "unknown", "unknown", "review"
