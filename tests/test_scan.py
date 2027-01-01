from pathlib import Path

from pqc_triage.scan import scan_path


def test_scan_sample_app_finds_usage_and_mentions(fixtures_dir: Path) -> None:
    findings = scan_path(fixtures_dir / "sample_app")
    assert findings
    files = {item.file for item in findings}
    assert any(path.endswith("session.py") for path in files)
    assert any(path.endswith("crypto-notes.md") for path in files)
    rules = {item.rule for item in findings}
    assert "RSA" in rules
    assert "SHA-1" in rules or "crypto-api" in rules
    assert all(item.line >= 1 for item in findings)
    assert all(item.context for item in findings)


def test_scan_python_marks_comment_and_string(fixtures_dir: Path) -> None:
    findings = scan_path(fixtures_dir / "sample_app" / "src" / "notes.py")
    hints = {item.extra.get("kind_hint") for item in findings}
    assert "comment" in hints
    assert "string_literal" in hints
    comment_findings = [item for item in findings if item.extra.get("kind_hint") == "comment"]
    assert comment_findings
    assert all(item.snippet.lstrip().startswith("#") for item in comment_findings)
    snippets = " ".join(item.snippet for item in findings)
    assert "secp256k1" in snippets or "ECDSA" in snippets
