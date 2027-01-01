"""Built-in regex and Python AST pre-scan for cryptographic mentions."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from pathlib import Path

from pqc_triage.ids import finding_id
from pqc_triage.models import Finding

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".pqc-triage-cache",
}

TEXT_SUFFIXES = {
    ".py",
    ".pyi",
    ".md",
    ".txt",
    ".rst",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".xml",
    ".html",
    ".js",
    ".ts",
    ".go",
    ".rs",
    ".java",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".cs",
    ".rb",
    ".php",
    ".sh",
    ".pem",
    ".crt",
    ".cnf",
}

# Public algorithm and API names commonly reported by crypto scanners.
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("RSA", re.compile(r"\bRSA\b|\brsa\.(generate|encrypt|decrypt|sign)|\bRSAPrivateKey\b", re.I)),
    ("ECDSA", re.compile(r"\bECDSA\b|\becdsa\b", re.I)),
    ("ECDH", re.compile(r"\bECDH\b|\becdh\b", re.I)),
    ("Ed25519", re.compile(r"\bEd25519\b|\bEdDSA\b", re.I)),
    ("X25519", re.compile(r"\bX25519\b", re.I)),
    ("secp256k1", re.compile(r"\bsecp256k1\b", re.I)),
    ("P-256", re.compile(r"\bP-256\b|\bsecp256r1\b|\bprime256v1\b|\bSECP256R1\b", re.I)),
    ("P-384", re.compile(r"\bP-384\b|\bsecp384r1\b", re.I)),
    ("DH", re.compile(r"\bDiffie[- ]Hellman\b|\bDHParameter|\bdiffie_hellman\b|\bDH\b")),
    ("DSA", re.compile(r"\bDSA\b")),
    ("SHA-1", re.compile(r"\bSHA-?1\b|\bsha1\b", re.I)),
    ("MD5", re.compile(r"\bMD5\b|\bmd5\b")),
    ("AES-128", re.compile(r"\bAES-?128\b|\bAES128\b", re.I)),
    ("AES", re.compile(r"\bAES(?!-?\d)\b|\bAESGCM\b|\bAES-GCM\b", re.I)),
    ("SHA-256", re.compile(r"\bSHA-?256\b|\bsha256\b", re.I)),
    (
        "TLS",
        re.compile(
            r"\bTLSv?1(\.[0-3])?\b|\bssl\.PROTOCOL_|\bSSLContext\b|\bcipher.?suite",
            re.I,
        ),
    ),
    (
        "crypto-api",
        re.compile(
            r"\b(cryptography\.hazmat|Crypto\.PublicKey|OpenSSL|hashlib|hmac|"
            r"generate_private_key|load_pem_private_key)\b"
        ),
    ),
]

PYTHON_CALL_NAMES = {
    "rsa": "RSA",
    "generate_private_key": "crypto-api",
    "ec": "ECDSA",
    "ECDH": "ECDH",
    "ECDSA": "ECDSA",
    "SHA1": "SHA-1",
    "sha1": "SHA-1",
    "MD5": "MD5",
    "md5": "MD5",
    "AES": "AES",
}


def scan_path(path: str | Path, *, context_lines: int = 3) -> list[Finding]:
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"scan path not found: {root}")
    files = [root] if root.is_file() else list(_iter_files(root))
    findings: list[Finding] = []
    for file_path in files:
        scan_root = root if root.is_dir() else root.parent
        findings.extend(scan_file(file_path, root=scan_root, context_lines=context_lines))
    return _dedupe(findings)


def scan_file(path: Path, *, root: Path, context_lines: int = 3) -> list[Finding]:
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return []
    relative = _relative(path, root)
    language = path.suffix.lower().lstrip(".") or None
    if path.suffix.lower() in {".py", ".pyi"}:
        return _scan_python(text, relative, language, context_lines)
    return _scan_regex(text, relative, language, context_lines)


def _iter_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for candidate in sorted(root.rglob("*")):
        if not candidate.is_file():
            continue
        if any(part in SKIP_DIRS for part in candidate.parts):
            continue
        if candidate.suffix.lower() in TEXT_SUFFIXES or candidate.name.lower() in {
            "dockerfile",
            "makefile",
        }:
            files.append(candidate)
    return files


def _scan_python(
    text: str, relative: str, language: str | None, context_lines: int
) -> list[Finding]:
    lines = text.splitlines()
    findings: list[Finding] = []
    comment_lines = _python_comment_lines(text)
    string_lines = _python_string_lines(text)

    try:
        tree = ast.parse(text)
    except SyntaxError:
        return _scan_regex(text, relative, language, context_lines)

    for node in ast.walk(tree):
        rule = _python_node_rule(node)
        if not rule:
            continue
        line = getattr(node, "lineno", None)
        if not line:
            continue
        snippet = lines[line - 1].strip() if 0 < line <= len(lines) else ""
        findings.append(
            _make_finding(
                relative,
                line,
                rule,
                snippet,
                lines,
                context_lines,
                language,
                extra={"ast": type(node).__name__},
            )
        )

    for line_no in sorted(comment_lines):
        snippet = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
        if not snippet.strip().startswith(("#", "//")):
            continue
        for rule in _regex_rules(snippet):
            findings.append(
                _make_finding(
                    relative,
                    line_no,
                    rule,
                    snippet.strip(),
                    lines,
                    context_lines,
                    language,
                    extra={"kind_hint": "comment"},
                )
            )

    for line_no in sorted(string_lines):
        snippet = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
        stripped = snippet.strip()
        # Keep string hints for assignments and docs; call sites stay usage candidates.
        if "(" not in stripped:
            for rule in _regex_rules(snippet):
                findings.append(
                    _make_finding(
                        relative,
                        line_no,
                        rule,
                        stripped,
                        lines,
                        context_lines,
                        language,
                        extra={"kind_hint": "string_literal"},
                    )
                )

    # Regex catch-all for names the AST visitor may miss (aliases, attributes).
    findings.extend(_scan_regex(text, relative, language, context_lines))
    return _prefer_comment_findings(findings, lines)


def _scan_regex(
    text: str, relative: str, language: str | None, context_lines: int
) -> list[Finding]:
    lines = text.splitlines()
    findings: list[Finding] = []
    for index, line in enumerate(lines, start=1):
        matched_rules: set[str] = set()
        for rule, pattern in PATTERNS:
            if rule in matched_rules:
                continue
            if pattern.search(line):
                matched_rules.add(rule)
                findings.append(
                    _make_finding(
                        relative,
                        index,
                        rule,
                        line.strip(),
                        lines,
                        context_lines,
                        language,
                    )
                )
    return findings


def _python_node_rule(node: ast.AST) -> str | None:
    if isinstance(node, ast.Call):
        name = _call_name(node.func)
        if name in PYTHON_CALL_NAMES:
            return PYTHON_CALL_NAMES[name]
        lowered = name.lower()
        if "rsa" in lowered:
            return "RSA"
        if "ecdsa" in lowered:
            return "ECDSA"
        if "ecdh" in lowered:
            return "ECDH"
        if "sha1" in lowered:
            return "SHA-1"
        if "md5" in lowered:
            return "MD5"
    if isinstance(node, ast.Attribute):
        if node.attr in PYTHON_CALL_NAMES:
            return PYTHON_CALL_NAMES[node.attr]
    if isinstance(node, ast.ImportFrom) and node.module:
        module = node.module.lower()
        if "rsa" in module:
            return "RSA"
        if module.startswith("cryptography") or module.startswith("crypto"):
            return "crypto-api"
        if module in {"hashlib", "hmac", "ssl"}:
            return "crypto-api"
    if isinstance(node, ast.Import):
        for alias in node.names:
            name = alias.name.lower()
            if name in {"hashlib", "hmac", "ssl"} or name.startswith("cryptography"):
                return "crypto-api"
    return None


def _call_name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _python_comment_lines(text: str) -> set[int]:
    lines: set[int] = set()
    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for token in tokens:
            if token.type == tokenize.COMMENT:
                lines.add(token.start[0])
    except tokenize.TokenError:
        return lines
    return lines


def _python_string_lines(text: str) -> set[int]:
    lines: set[int] = set()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return lines
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _first_regex_rule(node.value) and getattr(node, "lineno", None):
                lines.add(node.lineno)
        if isinstance(node, ast.JoinedStr) and getattr(node, "lineno", None):
            snippet = ast.get_source_segment(text, node) or ""
            if _first_regex_rule(snippet):
                lines.add(node.lineno)
    return lines


def _regex_rules(text: str) -> list[str]:
    return [rule for rule, pattern in PATTERNS if pattern.search(text)]


def _first_regex_rule(text: str) -> str | None:
    rules = _regex_rules(text)
    return rules[0] if rules else None


def _make_finding(
    file: str,
    line: int,
    rule: str,
    snippet: str,
    lines: list[str],
    context_lines: int,
    language: str | None,
    extra: dict | None = None,
) -> Finding:
    start = max(1, line - context_lines)
    end = min(len(lines), line + context_lines)
    context = "\n".join(f"{n:>4}| {lines[n - 1]}" for n in range(start, end + 1))
    return Finding(
        id=finding_id(file, line, rule, snippet),
        file=file,
        line=line,
        rule=rule,
        snippet=snippet,
        context=context,
        language=language,
        source="builtin-scan",
        extra=extra or {},
    )


def _prefer_comment_findings(findings: list[Finding], lines: list[str]) -> list[Finding]:
    comment_only = {
        index
        for index, line in enumerate(lines, start=1)
        if line.strip().startswith(("#", "//"))
    }
    kept: list[Finding] = []
    for item in findings:
        if item.line in comment_only and item.extra.get("kind_hint") != "comment":
            continue
        kept.append(item)
    return kept


def _relative(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, int, str]] = set()
    unique: list[Finding] = []
    for item in findings:
        key = (item.file, item.line, item.rule or "")
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    unique.sort(key=lambda item: (item.file, item.line, item.rule or ""))
    specific_lines = {
        (item.file, item.line)
        for item in unique
        if item.rule and item.rule != "crypto-api"
    }
    return [
        item
        for item in unique
        if item.rule != "crypto-api" or (item.file, item.line) not in specific_lines
    ]
