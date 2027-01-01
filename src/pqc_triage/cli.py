"""Command-line interface for pqc-triage."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pqc_triage._version import __version__
from pqc_triage.config import Settings
from pqc_triage.ingest import IngestError
from pqc_triage.pipeline import triage_file, triage_path
from pqc_triage.report import write_reports
from pqc_triage.scan import scan_path


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 2
    try:
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "triage":
            return _cmd_triage(args)
        if args.command == "prescan":
            return _cmd_prescan(args)
    except (FileNotFoundError, IngestError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    parser.print_help()
    return 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-triage",
        description=(
            "Triage cryptographic findings for post-quantum migration planning "
            "using an OpenAI-compatible LLM."
        ),
    )
    parser.add_argument("--version", action="version", version=f"pqc-triage {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Pre-scan a file or directory, then triage findings")
    _add_common(scan)
    scan.add_argument("path", help="File or directory to scan")

    triage = sub.add_parser("triage", help="Triage findings from JSON, JSONL, or CycloneDX CBOM")
    _add_common(triage)
    triage.add_argument("findings", help="Path to findings JSON, JSONL, or CBOM")

    prescan = sub.add_parser("prescan", help="Run the built-in scanner and write raw findings JSON")
    prescan.add_argument("path", help="File or directory to scan")
    prescan.add_argument(
        "-o",
        "--output",
        default="-",
        help="Output JSON path, or - for stdout (default)",
    )
    return parser


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--backend",
        choices=("auto", "mock", "openai"),
        default="auto",
        help="LLM backend. auto uses openai when env vars are set, otherwise mock.",
    )
    parser.add_argument(
        "--lang",
        default="en",
        help="Report language: en or pt-BR (default: en)",
    )
    parser.add_argument(
        "-o",
        "--out",
        default="out",
        help="Output directory for triage.json and triage.md (default: out)",
    )
    parser.add_argument("--cache-dir", default=None, help="Classification cache directory")
    parser.add_argument("--no-cache", action="store_true", help="Disable the content-hash cache")


def _settings_from_args(args: argparse.Namespace) -> Settings:
    return Settings.from_env(
        backend=args.backend,
        cache_dir=args.cache_dir,
        no_cache=args.no_cache,
    )


def _cmd_scan(args: argparse.Namespace) -> int:
    settings = _settings_from_args(args)
    report = triage_path(args.path, settings=settings, language=args.lang)
    return _emit(report, args.out)


def _cmd_triage(args: argparse.Namespace) -> int:
    settings = _settings_from_args(args)
    report = triage_file(args.findings, settings=settings, language=args.lang)
    return _emit(report, args.out)


def _cmd_prescan(args: argparse.Namespace) -> int:
    findings = scan_path(args.path)
    payload = [item.model_dump(mode="json") for item in findings]
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if args.output == "-":
        sys.stdout.write(text)
    else:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"wrote {len(findings)} findings to {args.output}")
    return 0


def _emit(report, output_dir: str) -> int:
    json_path, md_path = write_reports(report, output_dir)
    print(f"backend: {report.backend}")
    print(f"findings: {len(report.findings)}")
    print(f"llm_calls: {report.usage.llm_calls}")
    print(f"cache_hits: {report.usage.cached_findings}")
    print(f"tokens: {report.usage.total_tokens}")
    if report.usage.estimated_cost_usd is not None:
        print(f"estimated_cost_usd: {report.usage.estimated_cost_usd:.6f}")
    print(f"wrote {json_path}")
    print(f"wrote {md_path}")
    errors = sum(1 for item in report.findings if item.error)
    return 1 if errors else 0
