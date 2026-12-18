"""Output formats: text, json, markdown and SARIF."""

from __future__ import annotations

import json
import sys

from . import __version__
from .model import Report

_COLOR = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
_GRADE_COLOR = {"A": "\033[32m", "B": "\033[32m", "C": "\033[33m", "D": "\033[31m", "F": "\033[1;31m"}
_END = "\033[0m"


def text(r: Report, color: bool | None = None) -> str:
    if color is None:
        color = sys.stdout.isatty()
    c = (lambda k, s: f"{k}{s}{_END}") if color else (lambda k, s: s)
    lines = [
        f"MCPScan {__version__}  -  {r.mode}: {r.subject}",
        f"Score: {c(_GRADE_COLOR[r.grade], f'{r.score}/100  grade {r.grade}')}   "
        + "  ".join(f"{k}: {v}" for k, v in r.counts().items() if v),
    ]
    for k, v in r.meta.items():
        lines.append(f"{k}: {v}")
    lines.append("")
    if not r.findings:
        lines.append("No findings.")
    for f in r.sorted():
        where = f"{f.target}:{f.line}" if f.line else f.target
        lines.append(f"{c(_COLOR[f.severity], f.severity.upper().ljust(9))} {f.check}  {f.title}")
        lines.append(f"          at {where}")
        if f.evidence:
            lines.append(f"          {f.evidence}")
        if f.fix:
            lines.append(f"          fix: {f.fix}")
    return "\n".join(lines)


def as_json(r: Report) -> str:
    return json.dumps(r.to_dict(), indent=2, ensure_ascii=False)


def markdown(r: Report) -> str:
    out = [f"## MCPScan report: {r.subject}", "",
           f"**Score:** {r.score}/100 (grade **{r.grade}**)  ", f"**Mode:** {r.mode}", ""]
    counts = [f"{k}: {v}" for k, v in r.counts().items() if v]
    if counts:
        out += ["**Findings:** " + ", ".join(counts), ""]
    if r.findings:
        out += ["| Severity | Check | Finding | Where | Evidence |", "|---|---|---|---|---|"]
        for f in r.sorted():
            where = f"{f.target}:{f.line}" if f.line else f.target
            ev = (f.evidence or "").replace("|", "\\|").replace("`", "'")[:120]
            out.append(f"| {f.severity} | {f.check} | {f.title} | `{where}` | {ev} |")
    else:
        out.append("No findings.")
    return "\n".join(out) + "\n"


def sarif(r: Report) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules, results = {}, []
    for f in r.sorted():
        rules.setdefault(f.check, {"id": f.check, "shortDescription": {"text": f.title},
                                   "help": {"text": f.fix or f.title},
                                   "properties": {"security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5",
                                                                        "low": "3.0", "info": "1.0"}[f.severity]}})
        res = {"ruleId": f.check, "level": level[f.severity],
               "message": {"text": f"{f.title}: {f.evidence}" if f.evidence else f.title}}
        if f.line:
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f.target.replace("\\", "/")},
                                                      "region": {"startLine": f.line}}}]
        else:
            res["locations"] = [{"logicalLocations": [{"name": f.target}]}]
        results.append(res)
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "MCPScan", "version": __version__,
                                         "informationUri": "https://github.com/S4udiHa4k3r/MCPScan",
                                         "rules": list(rules.values())}},
                     "results": results}]}
    return json.dumps(doc, indent=2)


FORMATS = {"text": text, "json": as_json, "md": markdown, "sarif": sarif}
