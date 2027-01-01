from pathlib import Path

from pqc_triage.ingest import load_findings


def test_load_generic_json(fixtures_dir: Path) -> None:
    findings = load_findings(fixtures_dir / "findings.json")
    assert len(findings) == 3
    assert findings[0].id == "json-rsa-usage"
    assert findings[0].file == "src/session.py"
    assert findings[1].file == "docs/crypto-notes.md"


def test_load_jsonl_aliases(fixtures_dir: Path) -> None:
    findings = load_findings(fixtures_dir / "findings.jsonl")
    assert len(findings) == 2
    assert findings[0].rule == "P-256"
    assert findings[1].file == "src/legacy_hash.py"
    assert findings[1].line == 8
    assert findings[1].rule == "SHA-1"
    assert "sha1" in findings[1].snippet


def test_load_cyclonedx_cbom(fixtures_dir: Path) -> None:
    findings = load_findings(fixtures_dir / "cbom.json")
    assert len(findings) == 2
    files = {item.file for item in findings}
    assert files == {"src/session.py", "src/kex.py"}
    assert all(item.source == "cbom" for item in findings)
