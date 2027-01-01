# Security

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories on this repository, or by contacting the maintainer through the GitHub account that owns the project.

Include:

- a description of the issue
- steps to reproduce
- affected versions
- any suggested fix

Do not open a public issue for an unpatched vulnerability.

## Scope notes

`pqc-triage` sends finding snippets and surrounding context to the LLM endpoint you configure. Treat that endpoint as a data processor. Do not send secrets, private keys, or customer data unless you have decided that transfer is acceptable.

API keys are read from environment variables only. Do not commit `.env` files or paste keys into issues.

LLM classifications require human review. The tool is not a security guarantee.

## Supported versions

Security fixes are applied to the latest `main` branch until tagged releases exist.
