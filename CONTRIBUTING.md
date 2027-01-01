# Contributing

Thanks for helping improve `pqc-triage`.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests
pytest
```

Tests run offline with the mock backend. Do not put API keys in the repository.

## Clean-room rule

This project is an independent open-source tool. Contributions must use public knowledge (for example NIST FIPS 203/204/205, NIST IR 8547, and CISA/NSA CNSA 2.0) and original code.

Do not paste proprietary scanner output from private systems, customer data, internal documents, or code from other private repositories. Do not add dependencies on private packages.

## Pull requests

- Keep changes focused.
- Add or update tests for behavior changes.
- Run `ruff check src tests` and `pytest` before opening a pull request.
- Describe user-visible changes in the README when the CLI, input formats, or report fields change.

## Reporting issues

Open a GitHub issue with the command you ran, the input format, and a redacted snippet. Remove secrets, private keys, and customer data first.
