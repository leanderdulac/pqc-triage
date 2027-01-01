"""Report strings for English and Brazilian Portuguese."""

from __future__ import annotations

STRINGS = {
    "en": {
        "title": "PQC triage report",
        "summary": "Summary",
        "total": "Findings",
        "real_usage": "Real cryptographic usage",
        "mentions": "Mentions (docs, comments, tests, literals, dead code)",
        "uncertain": "Uncertain",
        "shor": "Shor-vulnerable public-key usage",
        "grover": "Grover-affected symmetric or hash usage",
        "weak": "Classically weak primitives",
        "usage_accounting": "Token and cost accounting",
        "prompt_tokens": "Prompt tokens",
        "completion_tokens": "Completion tokens",
        "total_tokens": "Total tokens",
        "llm_calls": "LLM calls",
        "cached": "Cache hits",
        "cost": "Estimated cost (USD)",
        "cost_unknown": "not estimated (set price environment variables)",
        "findings": "Findings",
        "file": "File",
        "line": "Line",
        "kind": "Kind",
        "primitive": "Primitive",
        "impact": "Quantum impact",
        "role": "Role",
        "migration": "Migration direction",
        "confidence": "Confidence",
        "rationale": "Rationale",
        "disclaimer_heading": "Limitations",
        "disclaimer": (
            "LLM classifications can be wrong. This report is an aid for human review "
            "and is not a security guarantee, certification, or proof that a system is "
            "ready for post-quantum migration."
        ),
        "backend": "Backend",
        "model": "Model",
        "language": "Language",
        "error": "Classification error",
        "from_cache": "from cache",
    },
    "pt-BR": {
        "title": "Relatório de triagem PQC",
        "summary": "Resumo",
        "total": "Achados",
        "real_usage": "Uso criptográfico real",
        "mentions": "Menções (documentação, comentários, testes, literais, código morto)",
        "uncertain": "Incerto",
        "shor": "Uso de chave pública vulnerável a Shor",
        "grover": "Uso simétrico ou de hash afetado por Grover",
        "weak": "Primitivas classicamente fracas",
        "usage_accounting": "Contabilidade de tokens e custo",
        "prompt_tokens": "Tokens de prompt",
        "completion_tokens": "Tokens de conclusão",
        "total_tokens": "Tokens totais",
        "llm_calls": "Chamadas ao LLM",
        "cached": "Acertos de cache",
        "cost": "Custo estimado (USD)",
        "cost_unknown": "não estimado (defina as variáveis de preço)",
        "findings": "Achados",
        "file": "Arquivo",
        "line": "Linha",
        "kind": "Tipo",
        "primitive": "Primitiva",
        "impact": "Impacto quântico",
        "role": "Papel",
        "migration": "Direção de migração",
        "confidence": "Confiança",
        "rationale": "Justificativa",
        "disclaimer_heading": "Limitações",
        "disclaimer": (
            "Classificações de LLM podem estar erradas. Este relatório auxilia a revisão "
            "humana e não é garantia de segurança, certificação nem prova de que um "
            "sistema esteja pronto para migração pós-quântica."
        ),
        "backend": "Backend",
        "model": "Modelo",
        "language": "Idioma",
        "error": "Erro de classificação",
        "from_cache": "do cache",
    },
}


def normalize_language(language: str) -> str:
    value = language.strip()
    lowered = value.lower().replace("_", "-")
    if lowered in {"pt", "pt-br", "ptbr"}:
        return "pt-BR"
    if lowered in {"en", "en-us", "en-gb"}:
        return "en"
    raise ValueError(f"unsupported language: {language}. Use en or pt-BR.")


def t(language: str, key: str) -> str:
    lang = normalize_language(language)
    return STRINGS[lang][key]
