"""Report renderers for baysoz-redosproof."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .model import Finding, Report
from .rules import rule_meta


def render_text(report: Report) -> str:
    lines: list[str] = []
    s = report.summary()
    lines.append("baysoz-redosproof by Baysöz Labs (baysozlabs@proton.me)")
    lines.append(
        f"sources={s['sources']} patterns_checked={s['patterns_checked']} "
        f"findings={s['findings']} errors={s['errors']}"
    )
    if report.errors:
        lines.append("")
        lines.append("ERRORS:")
        for e in report.errors:
            lines.append(f"  - {e}")
    if report.findings:
        lines.append("")
        lines.append("FINDINGS:")
        for f in report.findings:
            ctx = f" [{f.location.context}]" if f.location.context else ""
            lines.append(
                f"- {f.severity.upper()} {f.rule_id} {f.location.source}{ctx}: {f.message}"
            )
            lines.append(f"  pattern: {f.location.pattern}")
            if f.witness:
                lines.append(f"  witness: {f.witness}")
            if f.remediation:
                lines.append(f"  fix: {f.remediation}")
    else:
        lines.append("")
        lines.append("No risky regex ambiguity patterns detected.")
    lines.append("")
    lines.append("Verdict: " + ("FAIL" if report.exit_code != 0 else "PASS"))
    return "\n".join(lines)


def render_json(report: Report) -> str:
    payload = {
        "tool": "baysoz-redosproof",
        "version": __version__,
        "vendor": "Baysöz Labs",
        "contact": "baysozlabs@proton.me",
        "summary": report.summary(),
        "errors": report.errors,
        "findings": [f.to_dict() for f in report.findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _sarif_level(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def render_sarif(report: Report) -> str:
    rules_index: dict[str, int] = {}
    sarif_rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    def ensure_rule(f: Finding) -> str:
        if f.rule_id in rules_index:
            return f.rule_id
        meta = rule_meta(f.rule_id)
        sarif_rules.append(
            {
                "id": f.rule_id,
                "name": meta["name"],
                "shortDescription": {"text": meta["name"]},
                "fullDescription": {"text": meta["description"]},
                "help": {"text": meta["help"]},
                "defaultConfiguration": {"level": _sarif_level(f.severity)},
                "properties": {
                    "security-severity": {
                        "critical": "9.0",
                        "high": "8.0",
                        "medium": "6.0",
                        "low": "3.0",
                    }.get(f.severity, "1.0"),
                    "tags": ["security", "redos", "regex", "appsec"],
                },
            }
        )
        rules_index[f.rule_id] = len(sarif_rules) - 1
        return f.rule_id

    for f in report.findings:
        ensure_rule(f)
        msg = f.message
        if f.witness:
            msg += f" Witness: {f.witness}"
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.location.source},
                            "region": {"startLine": f.location.line, "startColumn": f.location.col},
                        }
                    }
                ],
                "properties": {
                    "pattern": f.location.pattern,
                    "context": f.location.context,
                    "witness": f.witness,
                    "remediation": f.remediation,
                    "severity": f.severity,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-redosproof",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-redosproof",
                        "organization": "Baysöz Labs",
                        "contact": {"email": "baysozlabs@proton.me"},
                        "rules": sarif_rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": len(report.errors) == 0,
                        "properties": {"errors": report.errors},
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
