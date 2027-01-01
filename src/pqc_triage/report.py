"""JSON and Markdown report writers."""

from __future__ import annotations

import json
from pathlib import Path

from pqc_triage.i18n import t
from pqc_triage.models import QuantumImpact, TriageReport, UsageKind


def write_reports(report: TriageReport, output_dir: str | Path) -> tuple[Path, Path]:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "triage.json"
    md_path = directory / "triage.md"
    json_path.write_text(render_json(report), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return json_path, md_path


def render_json(report: TriageReport) -> str:
    return json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"


def render_markdown(report: TriageReport) -> str:
    lang = report.language
    lines = [
        f"# {t(lang, 'title')}",
        "",
        f"- {t(lang, 'backend')}: `{report.backend}`",
        f"- {t(lang, 'model')}: `{report.model or '-'}`",
        f"- {t(lang, 'language')}: `{report.language}`",
        "",
        f"## {t(lang, 'summary')}",
        "",
        f"- {t(lang, 'total')}: {len(report.findings)}",
        f"- {t(lang, 'real_usage')}: {_count_kind(report, UsageKind.usage)}",
        f"- {t(lang, 'mentions')}: {_count_kind(report, UsageKind.mention)}",
        f"- {t(lang, 'uncertain')}: {_count_kind(report, UsageKind.uncertain)}",
        (
            f"- {t(lang, 'shor')}: "
            f"{_count_impact(report, QuantumImpact.shor_broken, usage_only=True)}"
        ),
        (
            f"- {t(lang, 'grover')}: "
            f"{_count_impact(report, QuantumImpact.grover_affected, usage_only=True)}"
        ),
        (
            f"- {t(lang, 'weak')}: "
            f"{_count_impact(report, QuantumImpact.classically_weak, usage_only=True)}"
        ),
        "",
        f"## {t(lang, 'usage_accounting')}",
        "",
        f"- {t(lang, 'prompt_tokens')}: {report.usage.prompt_tokens}",
        f"- {t(lang, 'completion_tokens')}: {report.usage.completion_tokens}",
        f"- {t(lang, 'total_tokens')}: {report.usage.total_tokens}",
        f"- {t(lang, 'llm_calls')}: {report.usage.llm_calls}",
        f"- {t(lang, 'cached')}: {report.usage.cached_findings}",
        f"- {t(lang, 'cost')}: {_format_cost(report, lang)}",
        "",
        f"## {t(lang, 'findings')}",
        "",
    ]
    for item in report.findings:
        classification = item.classification
        cache_note = f" ({t(lang, 'from_cache')})" if item.from_cache else ""
        lines.extend(
            [
                f"### `{item.finding.file}:{item.finding.line}`"
                + (f" · `{item.finding.rule}`" if item.finding.rule else "")
                + cache_note,
                "",
                f"- {t(lang, 'kind')}: `{classification.usage_kind.value}`"
                + (
                    f" / `{classification.mention_reason.value}`"
                    if classification.mention_reason
                    else ""
                ),
                f"- {t(lang, 'primitive')}: `{classification.primitive}`",
                f"- {t(lang, 'impact')}: `{classification.quantum_impact.value}`",
                f"- {t(lang, 'role')}: `{classification.role.value}`",
                f"- {t(lang, 'migration')}: {classification.migration}",
                f"- {t(lang, 'confidence')}: {classification.confidence:.2f}",
                f"- {t(lang, 'rationale')}: {classification.rationale}",
            ]
        )
        if item.error:
            lines.append(f"- {t(lang, 'error')}: {item.error}")
        snippet = item.finding.snippet.strip()
        if snippet:
            lines.extend(["", "```", snippet, "```"])
        lines.append("")
    lines.extend(
        [
            f"## {t(lang, 'disclaimer_heading')}",
            "",
            report.disclaimer,
            "",
        ]
    )
    return "\n".join(lines)


def _count_kind(report: TriageReport, kind: UsageKind) -> int:
    return sum(1 for item in report.findings if item.classification.usage_kind == kind)


def _count_impact(report: TriageReport, impact: QuantumImpact, *, usage_only: bool) -> int:
    total = 0
    for item in report.findings:
        if usage_only and not item.classification.is_real_usage:
            continue
        if item.classification.quantum_impact == impact:
            total += 1
    return total


def _format_cost(report: TriageReport, lang: str) -> str:
    if report.usage.estimated_cost_usd is None:
        return t(lang, "cost_unknown")
    return f"{report.usage.estimated_cost_usd:.6f}"
