"""Command-line interface for depscan."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .core import Finding, RULES, ScanResult, scan_paths

_ANSI = {
    "HIGH": "\033[1;31m",
    "MEDIUM": "\033[1;33m",
    "LOW": "\033[36m",
    "OK": "\033[1;32m",
    "DIM": "\033[2m",
    "BOLD": "\033[1m",
    "RESET": "\033[0m",
}


def _color(text: str, key: str, enabled: bool) -> str:
    return f"{_ANSI[key]}{text}{_ANSI['RESET']}" if enabled else text


def _format_text(result: ScanResult, *, color: bool) -> str:
    lines: list[str] = []
    by_file: dict[str, list[Finding]] = {}
    for f in result.findings:
        by_file.setdefault(f.file, []).append(f)

    for filepath, items in by_file.items():
        lines.append(_color(filepath, "BOLD", color))
        for item in items:
            loc = f":{item.line}" if item.line is not None else ""
            sev = _color(f"{item.severity:<6}", item.severity, color)
            rule = _color(item.rule_id, "DIM", color)
            lines.append(f"  {sev} {rule}  {item.message}{_color(loc, 'DIM', color)}")
        lines.append("")

    for err in result.errors:
        lines.append(f"{_color('ERROR', 'HIGH', color)}  {err}")

    if not result.files_scanned and not result.errors:
        return "\n".join(lines + ["No supported manifests found."])

    summary = (
        f"Scanned {len(result.files_scanned)} manifest(s): "
        f"{result.high_count} high, {result.medium_count} medium, {result.low_count} low"
    )
    if result.high_count == result.medium_count == result.low_count == 0 and not result.errors:
        lines.append(_color(summary + " — clean!", "OK", color))
    else:
        lines.append(summary)
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="depscan",
        description="Zero-dependency offline dependency hygiene & supply-chain linter for package.json, pyproject.toml, requirements.txt, and go.mod.",
    )
    parser.add_argument("paths", nargs="*", help="Files or directories to scan (defaults to current directory).")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit findings as JSON.")
    parser.add_argument("--strict", action="store_true", help="Enable strict checks (unbounded >=) and exit 2 on medium/low warnings.")
    parser.add_argument("--ignore", action="append", default=[], metavar="RULES", help="Rule ID(s) to ignore, comma-separated or repeated (e.g. --ignore DEP006).")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")
    parser.add_argument("--version", action="version", version=f"depscan {__version__}")
    return parser


def _parse_ignores(raw_ignores: Sequence[str]) -> list[str]:
    return [part.strip().upper() for entry in raw_ignores for part in entry.split(",") if part.strip()]


def compute_exit_code(result: ScanResult, *, strict: bool) -> int:
    if result.errors or result.high_count > 0:
        return 1
    if strict and (result.medium_count > 0 or result.low_count > 0):
        return 2
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    ignores = _parse_ignores(args.ignore)
    unknown = [r for r in ignores if r not in RULES]
    if unknown:
        print(f"depscan: unknown rule ID(s): {', '.join(unknown)}", file=sys.stderr)
        return 1

    result = scan_paths([Path(p) for p in args.paths], strict=args.strict, ignore=ignores)
    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        use_color = not args.no_color and not os.environ.get("NO_COLOR") and sys.stdout.isatty()
        print(_format_text(result, color=use_color))
    return compute_exit_code(result, strict=args.strict)
