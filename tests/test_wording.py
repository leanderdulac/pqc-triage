from pathlib import Path

FORBIDDEN = (
    "quantum-safe",
    "quantum-proof",
    "quantum safe",
    "quantum proof",
)


def test_docs_avoid_forbidden_wording(repo_root: Path) -> None:
    docs = [
        repo_root / "README.md",
        repo_root / "CONTRIBUTING.md",
        repo_root / "SECURITY.md",
    ]
    for path in docs:
        text = path.read_text(encoding="utf-8").lower()
        for phrase in FORBIDDEN:
            assert phrase not in text, f"{path.name} contains forbidden phrase: {phrase}"
