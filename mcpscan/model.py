"""Findings, scoring and the scan report."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
PENALTY = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}


@dataclass
class Finding:
    check: str          # stable id, e.g. MCP-T001
    title: str
    severity: str
    target: str         # tool name, config server name or file path
    evidence: str = ""
    fix: str = ""
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v not in (None, "")}


def grade(score: int) -> str:
    for cutoff, letter in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= cutoff:
            return letter
    return "F"


@dataclass
class Report:
    subject: str
    mode: str
    findings: list[Finding] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    def add(self, *findings: Finding) -> None:
        self.findings.extend(findings)

    @property
    def score(self) -> int:
        # The same check hitting many targets counts fully once, then at a quarter,
        # so one noisy pattern cannot drown out everything else.
        total, seen = 0.0, set()
        for f in self.sorted():
            p = PENALTY[f.severity]
            total += p / 4 if f.check in seen else p
            seen.add(f.check)
        return max(0, round(100 - total))

    @property
    def grade(self) -> str:
        return grade(self.score)

    def counts(self) -> dict[str, int]:
        return {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEVERITIES.index(f.severity), f.check, f.target))

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "mode": self.mode,
            "score": self.score,
            "grade": self.grade,
            "counts": self.counts(),
            "meta": self.meta,
            "findings": [f.to_dict() for f in self.sorted()],
        }
