"""CLI for baysoz-redosproof."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __author__, __email__, __version__
from .analyzer import analyze_pattern
from .loader import LoadError, load_patterns_from_inputs
from .model import AnalysisResult, Report
from .report import render_json, render_sarif, render_text


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="redosproof",
        description=(
            "baysoz-redosproof: offline regex ReDoS ambiguity oracle with adversarial witnesses "
            "and SARIF CI gates by Baysöz Labs."
        ),
        epilog=f"Built by {__author__} <{__email__}>. https://github.com/yazilimbaysoz-svg/baysoz-redosproof",
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"redosproof {__version__} — {__author__} <{__email__}>",
    )
    p.add_argument(
        "inputs",
        nargs="*",
        help="Regex files (.json/.yaml/.txt) or literal patterns with --pattern.",
    )
    p.add_argument(
        "-p",
        "--pattern",
        action="append",
        default=[],
        help="Inline regex pattern to analyze (repeatable).",
    )
    p.add_argument(
        "-f",
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text).",
    )
    p.add_argument(
        "-o",
        "--output",
        help="Write report to file instead of stdout.",
    )
    p.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="medium",
        help="Minimum severity causing exit 1 (default: medium). 'none' disables.",
    )
    p.add_argument(
        "--list-rules",
        action="store_true",
        help="List detection rules and exit.",
    )
    return p


def _list_rules() -> str:
    from .rules import RULES

    lines = [f"baysoz-redosproof rules — {__author__} <{__email__}>", ""]
    for rid, meta in RULES.items():
        lines.append(f"{rid} [{meta['severity']}] {meta['name']}: {meta['description']}")
    return "\n".join(lines)


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "none": 99}


def _apply_fail_on(report: Report, fail_on: str) -> int:
    if report.errors:
        return 2
    if fail_on == "none":
        return 0
    threshold = _SEV_RANK.get(fail_on, 2)
    for f in report.findings:
        if _SEV_RANK.get(f.severity, 9) <= threshold:
            return 1
    return 0


def run(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        print(_list_rules())
        return 0

    inline_patterns: list[str] = list(args.pattern)
    files: list[str] = []

    # Heuristic: treat existing paths as files; otherwise as literal patterns.
    if not inline_patterns:
        for item in args.inputs:
            p = Path(item)
            if p.exists() and p.is_file():
                files.append(item)
            else:
                # allow literal pattern only when it looks like a regex-ish token; otherwise error
                if p.exists():
                    files.append(item)
                else:
                    inline_patterns.append(item)
    else:
        # when --pattern is used, positionals are files
        for item in args.inputs:
            files.append(item)

    if not inline_patterns and not files:
        parser.print_usage(sys.stderr)
        print("redosproof: error: provide at least one pattern (-p) or input file", file=sys.stderr)
        return 2

    report = Report()
    try:
        items = load_patterns_from_inputs(inline_patterns, files)
    except LoadError as exc:
        print(f"redosproof: error: {exc}", file=sys.stderr)
        return 2

    if not items:
        print("redosproof: error: no patterns found in input", file=sys.stderr)
        return 2

    # Group by source for clean reporting
    by_source: dict[str, list[tuple[str, str, str]]] = {}
    for pat, ctx, flags, source in items:
        by_source.setdefault(source, []).append((pat, ctx, flags))

    for source, entries in by_source.items():
        result = AnalysisResult(source=source)
        for pat, ctx, flags in entries:
            r = analyze_pattern(pat, source=source, context=ctx, flags=_parse_flags_safe(flags))
            result.patterns_checked += r.patterns_checked
            result.findings.extend(r.findings)
            result.errors.extend(r.errors)
        # dedupe per source
        seen: set[tuple[str, str, str, str]] = set()
        uniq = []
        for f in result.findings:
            k = (f.rule_id, f.location.pattern, f.location.context, f.message)
            if k in seen:
                continue
            seen.add(k)
            uniq.append(f)
        result.findings = uniq
        report.results.append(result)

    if args.format == "json":
        out = render_json(report)
    elif args.format == "sarif":
        out = render_sarif(report)
    else:
        out = render_text(report)

    if args.output:
        try:
            Path(args.output).write_text(out, encoding="utf-8")
        except OSError as exc:
            print(f"redosproof: error: cannot write output: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(out)

    return _apply_fail_on(report, args.fail_on)


def _parse_flags_safe(flag_str: str) -> int:
    from .analyzer import parse_flags

    try:
        return parse_flags(flag_str)
    except Exception:
        return 0


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()
