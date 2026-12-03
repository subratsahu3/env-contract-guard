"""CLI for Env Contract Guard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .scanner import ContractReport, generate_env_example, scan_repository


def render_text_report(report: ContractReport) -> str:
    lines = [
        "=" * 74,
        f" ENV CONTRACT GUARD :: {Path(report.root_path).name}",
        "=" * 74,
        f" Files Scanned : {report.files_scanned}",
        f" Code Env Vars : {len(report.code_vars)} | .env.example: {len(report.env_example_vars)} | Dockerfile: {len(report.dockerfile_vars)}",
        f" Findings      : {report.error_count} error(s), {report.warning_count} warning(s)",
        "",
    ]
    if not report.findings:
        lines.append(" [OK] No environment contract drift detected.")
    else:
        lines.append(" [FINDINGS]")
        for f in report.findings:
            lines.append(f"   [{f.severity:<7}] {f.kind} ({f.location}) -> {f.message}")
    lines.append("=" * 74)
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="env-contract-guard", description="AST-driven .env & Dockerfile drift verifier.")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan a repository directory for env contract drift.")
    scan.add_argument("path", nargs="?", default=".", help="Repository directory to scan.")
    scan.add_argument("--format", choices=("text", "json"), default="text")
    scan.add_argument("--json-out", default=None)
    scan.add_argument("--emit-env-example", default=None, help="Write generated .env.example to path.")
    scan.add_argument("--strict", action="store_true", help="Exit with code 2 if any ERROR findings exist.")

    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    if not args.command:
        parser.print_help()
        return 0

    try:
        report = scan_repository(args.path)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    payload = json.dumps(report.to_dict(), indent=2)
    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload, encoding="utf-8")

    if args.emit_env_example:
        out_env = Path(args.emit_env_example)
        out_env.parent.mkdir(parents=True, exist_ok=True)
        out_env.write_text(generate_env_example(report), encoding="utf-8")

    print(payload if args.format == "json" else render_text_report(report))
    if args.strict and report.error_count > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
