import json
from pathlib import Path

from pqc_triage.cli import main
from pqc_triage.llm import OpenAICompatBackend


def test_cli_scan_sample_app_mock(fixtures_dir: Path, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("PQC_TRIAGE_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    out = tmp_path / "out"
    code = main(
        [
            "scan",
            str(fixtures_dir / "sample_app"),
            "--backend",
            "mock",
            "--lang",
            "en",
            "--out",
            str(out),
            "--cache-dir",
            str(tmp_path / "cache"),
        ]
    )
    assert code == 0
    report = json.loads((out / "triage.json").read_text(encoding="utf-8"))
    assert report["backend"] == "mock"
    assert report["findings"]
    markdown = (out / "triage.md").read_text(encoding="utf-8")
    assert "PQC triage report" in markdown


def test_cli_triage_cbom_pt_br(fixtures_dir: Path, tmp_path: Path) -> None:
    out = tmp_path / "out-pt"
    code = main(
        [
            "triage",
            str(fixtures_dir / "cbom.json"),
            "--backend",
            "mock",
            "--lang",
            "pt-BR",
            "--out",
            str(out),
            "--no-cache",
        ]
    )
    assert code == 0
    markdown = (out / "triage.md").read_text(encoding="utf-8")
    assert "Relatório de triagem PQC" in markdown


def test_cli_prescan(fixtures_dir: Path, tmp_path: Path) -> None:
    output = tmp_path / "findings.json"
    code = main(["prescan", str(fixtures_dir / "sample_app"), "-o", str(output)])
    assert code == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert isinstance(payload, list)
    assert payload


def test_openai_backend_posts_chat_completions(monkeypatch) -> None:
    captured = {}

    class FakeResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {
                "choices": [{"message": {"content": '{"results": []}'}}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
            }

    class FakeClient:
        def post(self, url, headers, json):
            captured["url"] = url
            captured["headers"] = headers
            captured["json"] = json
            return FakeResponse()

    backend = OpenAICompatBackend(
        base_url="https://api.inference.net/v1",
        api_key="test-key",
        model="demo-model",
        client=FakeClient(),  # type: ignore[arg-type]
    )
    result = backend.complete([{"role": "user", "content": "hi"}])
    assert captured["url"] == "https://api.inference.net/v1/chat/completions"
    assert captured["headers"]["Authorization"] == "Bearer test-key"
    assert captured["json"]["model"] == "demo-model"
    assert captured["json"]["response_format"] == {"type": "json_object"}
    assert result.total_tokens == 18
    assert "OPENAI_API_KEY" not in json.dumps(captured)
