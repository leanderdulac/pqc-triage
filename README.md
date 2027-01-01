# pqc-triage

LLM-assisted triage of cryptographic findings for post-quantum migration planning.

`pqc-triage` is a small Python CLI and library. It takes raw findings from a crypto scanner, a CycloneDX CBOM, or a built-in regex/AST pre-scan, then asks an OpenAI-compatible LLM to decide what each hit actually is: real cryptographic usage or a mere mention, which primitive and parameters appear, whether the primitive is quantum-vulnerable, what role it plays, and a suggested migration direction.

Maintainer: Leandro França de Mello.

## Why triage matters

Crypto scanners are useful, and they over-report. A match on `RSA`, `P-256`, `SHA-1`, or `AES-128` can be:

- a live key exchange, signature, or encryption call
- a comment, docstring, or design note
- a test fixture or assertion string
- dead or unreachable code
- a TLS configuration that still needs a human to interpret

Migration planning depends on that distinction. Counting every mention as usage inflates the inventory and hides the calls that matter. `pqc-triage` keeps the scanner output, then adds a structured classification, a confidence score, and a short rationale so a reviewer can accept, correct, or discard each item.

Public standards and guidance used in the prompts include NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST IR 8547, and CISA/NSA CNSA 2.0. The tool does not invent a private scoring methodology.

## What it classifies

For each finding the model returns JSON with:

- real usage vs. mention (`usage`, `mention`, or `uncertain`)
- mention reason when applicable (`comment`, `documentation`, `test`, `string_literal`, `dead_code`, `other`)
- primitive and parameters
- quantum impact: Shor-broken public key, Grover-affected symmetric/hash, classically weak, not applicable, or unknown
- usage role: key exchange, signature, encryption, hashing, certificate, MAC, KDF, other, or unknown
- suggested migration direction (for example ML-KEM, ML-DSA, SLH-DSA, hybrid, AES-256)
- confidence and a short rationale

Malformed model output is validated with Pydantic and retried. Results are cached by content hash. Token counts are recorded; optional USD prices turn those counts into a cost estimate.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .

# Offline demo on the synthetic sample app (no API key)
pqc-triage scan fixtures/sample_app --backend mock --out out
```

That writes `out/triage.json` and `out/triage.md`.

Triage an existing findings file:

```bash
pqc-triage triage fixtures/findings.json --backend mock --lang pt-BR --out out-pt
pqc-triage triage fixtures/cbom.json --backend mock --out out-cbom
pqc-triage prescan fixtures/sample_app -o findings.json
```

### Real OpenAI-compatible endpoint

Set the base URL, model, and API key from the environment. No keys are hard-coded.

Inference.net exposes an OpenAI-compatible Chat Completions API at `https://api.inference.net/v1`:

```bash
export PQC_TRIAGE_BASE_URL="https://api.inference.net/v1"
export PQC_TRIAGE_MODEL="deepseek-v4.1-flash-1017"
export PQC_TRIAGE_API_KEY="your-key"

pqc-triage scan fixtures/sample_app --backend openai --out out-live
```

`OPENAI_BASE_URL` and `OPENAI_API_KEY` are accepted as fallbacks. `--backend auto` (the default) uses the OpenAI-compatible backend when base URL, model, and API key are all set; otherwise it uses the offline mock backend.

Optional tuning:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PQC_TRIAGE_BATCH_SIZE` | `8` | Findings per LLM request |
| `PQC_TRIAGE_CONCURRENCY` | `4` | Parallel batch requests |
| `PQC_TRIAGE_CACHE_DIR` | `.pqc-triage-cache` | Content-hash cache |
| `PQC_TRIAGE_TIMEOUT` | `60` | HTTP timeout in seconds |
| `PQC_TRIAGE_INPUT_USD_PER_MILLION` | unset | Input token price for cost estimates |
| `PQC_TRIAGE_OUTPUT_USD_PER_MILLION` | unset | Output token price for cost estimates |

See `.env.example`.

## Input formats

Generic JSON (a list, or an object with a `findings` array):

```json
{
  "findings": [
    {
      "file": "src/session.py",
      "line": 9,
      "rule": "RSA",
      "snippet": "private_key = rsa.generate_private_key(...)",
      "context": "surrounding code"
    }
  ]
}
```

JSONL uses the same fields, one object per line. Common aliases such as `path`, `lineno`, `code`, and `algorithm` are accepted.

CycloneDX CBOM: cryptographic-asset components with `cryptoProperties` and `evidence.occurrences` are converted into findings.

The built-in pre-scan walks text files, applies regular expressions for names such as RSA, ECDSA, secp256k1, P-256, DH, SHA-1, AES-128, and TLS settings, and uses the Python AST plus tokenizer to catch calls, comments, and string literals.

## Example output

Mock run on `fixtures/findings.json` (abridged):

```markdown
# PQC triage report

- Backend: `mock`
- Model: `mock-heuristic`
- Language: `en`

## Summary

- Findings: 3
- Real cryptographic usage: 2
- Mentions (docs, comments, tests, literals, dead code): 1
- Shor-vulnerable public-key usage: 1
- Grover-affected symmetric or hash usage: 1

### `src/session.py:9` · `RSA`

- Kind: `usage`
- Primitive: `RSA`
- Quantum impact: `shor_broken`
- Role: `encryption`
- Migration direction: ML-DSA for signatures or ML-KEM hybrid for key establishment
- Confidence: 0.70
- Rationale: Mock backend treated RSA as real usage with role encryption.

### `docs/crypto-notes.md:3` · `RSA`

- Kind: `mention` / `documentation`
- Primitive: `RSA`
- Quantum impact: `shor_broken`
```

Portuguese reports use `--lang pt-BR`. The JSON report always uses the English schema field names so downstream tools stay stable.

The mock backend is a deterministic heuristic for tests and local demos. Use a real model for actual review work.

## Library

```python
from pqc_triage.config import Settings
from pqc_triage.pipeline import triage_path

settings = Settings.from_env(backend="mock")
report = triage_path("fixtures/sample_app", settings=settings, language="en")
print(report.usage.total_tokens)
```

## Limitations

- LLM results need human review. Models misread context, miss dead code, and can confuse a mention with a call.
- This tool is not a security guarantee, certification, or compliance assessment.
- The built-in pre-scan is intentionally simple. It is a convenience for demos and small trees, not a replacement for a dedicated cryptographic inventory scanner.
- Classification quality depends on the model, the snippet, and the surrounding context you provide.
- Cost estimates appear only when you set the optional price environment variables.
- The mock backend does not call an LLM.

## Roadmap

- Richer CBOM coverage (protocols, certificates, and related crypto assets)
- Optional SARIF export
- Per-finding reviewer annotations written back to JSON
- Additional language-aware pre-scans beyond Python AST
- Configurable prompt packs that stay limited to public standards text

## Development

```bash
pip install -e ".[dev]"
ruff check src tests
pytest
```

CI runs lint and tests on GitHub Actions.

## License

Apache License 2.0. See [LICENSE](LICENSE).
