from pathlib import Path

from pqc_triage.config import Settings
from pqc_triage.pipeline import triage_file
from pqc_triage.report import render_markdown, write_reports


def test_markdown_english_and_portuguese(fixtures_dir: Path, tmp_path: Path) -> None:
    settings = Settings.from_env(backend="mock", cache_dir=str(tmp_path / "cache"))
    report_en = triage_file(fixtures_dir / "findings.json", settings=settings, language="en")
    report_pt = triage_file(fixtures_dir / "findings.json", settings=settings, language="pt-BR")
    md_en = render_markdown(report_en)
    md_pt = render_markdown(report_pt)
    assert "PQC triage report" in md_en
    assert "Limitations" in md_en
    assert "Relatório de triagem PQC" in md_pt
    assert "Limitações" in md_pt
    assert "human review" in md_en
    assert "revisão" in md_pt


def test_write_reports(fixtures_dir: Path, tmp_path: Path) -> None:
    settings = Settings.from_env(backend="mock", cache_dir=str(tmp_path / "cache"))
    report = triage_file(fixtures_dir / "findings.json", settings=settings, language="en")
    json_path, md_path = write_reports(report, tmp_path / "out")
    assert json_path.is_file()
    assert md_path.is_file()
    text = json_path.read_text(encoding="utf-8")
    assert "json-rsa-usage" in text
