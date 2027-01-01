"""Pydantic models for findings, classifications, and reports."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class UsageKind(str, Enum):
    usage = "usage"
    mention = "mention"
    uncertain = "uncertain"


class MentionReason(str, Enum):
    comment = "comment"
    documentation = "documentation"
    test = "test"
    string_literal = "string_literal"
    dead_code = "dead_code"
    other = "other"


class QuantumImpact(str, Enum):
    shor_broken = "shor_broken"
    grover_affected = "grover_affected"
    classically_weak = "classically_weak"
    not_applicable = "not_applicable"
    unknown = "unknown"


class CryptoRole(str, Enum):
    key_exchange = "key_exchange"
    signature = "signature"
    encryption = "encryption"
    hashing = "hashing"
    certificate = "certificate"
    mac = "mac"
    kdf = "kdf"
    other = "other"
    unknown = "unknown"


class Finding(BaseModel):
    """A raw cryptographic finding from a scanner or the built-in pre-scan."""

    id: str
    file: str
    line: int = Field(ge=1)
    column: int | None = Field(default=None, ge=1)
    rule: str | None = None
    snippet: str = ""
    context: str = ""
    language: str | None = None
    source: str = "generic"
    extra: dict[str, Any] = Field(default_factory=dict)

    @field_validator("snippet", "context", mode="before")
    @classmethod
    def _none_to_empty(cls, value: Any) -> Any:
        return "" if value is None else value


class Classification(BaseModel):
    """Structured LLM triage result for a single finding."""

    finding_id: str
    is_real_usage: bool
    usage_kind: UsageKind
    mention_reason: MentionReason | None = None
    primitive: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    quantum_impact: QuantumImpact
    role: CryptoRole
    migration: str
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str

    @field_validator("primitive", "migration", "rationale")
    @classmethod
    def _non_empty(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must be a non-empty string")
        return text


class TokenUsage(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cached_findings: int = 0
    llm_calls: int = 0
    estimated_cost_usd: float | None = None


class TriagedFinding(BaseModel):
    finding: Finding
    classification: Classification
    from_cache: bool = False
    error: str | None = None


class TriageReport(BaseModel):
    tool: str = "pqc-triage"
    version: str
    language: str
    backend: str
    model: str | None = None
    findings: list[TriagedFinding]
    usage: TokenUsage
    disclaimer: str
