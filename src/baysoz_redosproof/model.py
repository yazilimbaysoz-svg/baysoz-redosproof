"""Data models for baysoz-redosproof."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class Location:
    source: str
    pattern: str
    line: int = 1
    col: int = 1
    context: str = ""


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    location: Location
    witness: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "source": self.location.source,
            "line": self.location.line,
            "col": self.location.col,
            "pattern": self.location.pattern,
            "context": self.location.context,
            "witness": self.witness,
            "remediation": self.remediation,
        }


@dataclass
class AnalysisResult:
    source: str
    findings: list[Finding] = field(default_factory=list)
    patterns_checked: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not any(f.severity in {"critical", "high", "medium"} for f in self.findings)


@dataclass
class Report:
    results: list[AnalysisResult] = field(default_factory=list)

    @property
    def findings(self) -> list[Finding]:
        out: list[Finding] = []
        for r in self.results:
            out.extend(r.findings)
        return sorted(
            out,
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule_id, f.location.source),
        )

    @property
    def patterns_checked(self) -> int:
        return sum(r.patterns_checked for r in self.results)

    @property
    def errors(self) -> list[str]:
        out: list[str] = []
        for r in self.results:
            out.extend(r.errors)
        return out

    @property
    def exit_code(self) -> int:
        # 0 clean, 1 findings, 2 usage/input error
        if self.errors:
            return 2
        return 1 if self.findings else 0

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return {
            "sources": len(self.results),
            "patterns_checked": self.patterns_checked,
            "findings": len(self.findings),
            "errors": len(self.errors),
            "severity_counts": counts,
            "ok": len(self.findings) == 0 and len(self.errors) == 0,
        }
