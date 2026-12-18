"""MCPScan command line.

  mcpscan server [opts] -- <command...>   start a stdio MCP server, list its tools, grade them
  mcpscan tools <tools.json>              grade a saved tools/list result
  mcpscan config [config.json ...]        audit MCP client configs (auto-discovers when none given)
  mcpscan source <path>                   audit a server's source code
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .checks import check_config, check_source, check_tools, load_config
from .live import ServerError, baseline_of, compare_baseline, list_tools
from .model import SEVERITIES, Report
from .report import FORMATS


def known_configs() -> list[Path]:  # mcpscan: ignore
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    cands = [
        appdata / "Claude" / "claude_desktop_config.json",  # mcpscan: ignore (scanner reads client configs)
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",  # mcpscan: ignore (scanner reads client configs)
        home / ".config" / "Claude" / "claude_desktop_config.json",  # mcpscan: ignore (scanner reads client configs)
        home / ".claude.json",
        home / ".cursor" / "mcp.json",  # mcpscan: ignore (scanner reads client configs)
        home / ".codeium" / "windsurf" / "mcp_config.json",
        Path.cwd() / ".mcp.json",  # mcpscan: ignore (scanner reads client configs)
        Path.cwd() / ".cursor" / "mcp.json",  # mcpscan: ignore (scanner reads client configs)
        Path.cwd() / ".vscode" / "mcp.json",  # mcpscan: ignore (scanner reads client configs)
    ]
    return [p for p in cands if p.is_file()]


def _config_blocks(data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """A config file can hold several server maps (~/.claude.json keeps one per project)."""
    blocks = [("", data)]
    for proj, pdata in (data.get("projects") or {}).items():
        if isinstance(pdata, dict) and pdata.get("mcpServers"):
            blocks.append((f"project {proj}: ", {"mcpServers": pdata["mcpServers"]}))
    return blocks


def _tools_from_file(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = (data.get("result") or data).get("tools", data.get("tools", []))
    return list(data)


def run(args: argparse.Namespace) -> Report:
    if args.cmd == "server":
        command = args.command[1:] if args.command[:1] == ["--"] else args.command
        if not command:
            raise SystemExit("mcpscan server: give the server command after --")
        rep = Report(" ".join(command), "server")
        try:
            info, tools = list_tools(command, timeout=args.timeout)
        except ServerError as e:
            raise SystemExit(f"mcpscan: {e}")
        rep.meta.update(server=f"{info.get('name', '?')} {info.get('version', '')}".strip(), tools=len(tools))
        rep.add(*check_tools(tools))
        _baseline(args, rep, tools)
        return rep
    if args.cmd == "tools":
        tools = _tools_from_file(Path(args.file))
        rep = Report(args.file, "tools")
        rep.meta["tools"] = len(tools)
        rep.add(*check_tools(tools))
        _baseline(args, rep, tools)
        return rep
    if args.cmd == "config":
        paths = [Path(p) for p in args.files] or known_configs()
        rep = Report(", ".join(str(p) for p in paths) or "(no configs found)", "config")
        nservers = 0
        for p in paths:
            data = load_config(p)
            for prefix, block in _config_blocks(data):
                for f in check_config(block):
                    f.target = f"{p.name}: {prefix}{f.target}"
                    rep.add(f)
                nservers += len(block.get("mcpServers") or block.get("servers") or {})
        rep.meta["servers"] = nservers
        return rep
    if args.cmd == "source":
        root = Path(args.path)
        if not root.exists():
            raise SystemExit(f"mcpscan: no such path {root}")
        findings, n = check_source(root, no_suppress=args.no_suppress)
        rep = Report(str(root), "source")
        rep.meta["files"] = n
        rep.add(*findings)
        return rep
    raise SystemExit(2)


def _baseline(args: argparse.Namespace, rep: Report, tools: list[dict[str, Any]]) -> None:
    if args.baseline and Path(args.baseline).is_file():
        rep.add(*compare_baseline(json.loads(Path(args.baseline).read_text(encoding="utf-8")), tools))
    if args.save_baseline:
        Path(args.save_baseline).write_text(json.dumps(baseline_of(tools), indent=2), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mcpscan", description="Security scanner for MCP servers and configs.")
    p.add_argument("--version", action="version", version=f"mcpscan {__version__}")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--format", "-f", choices=sorted(FORMATS), default="text")
    common.add_argument("--output", "-o", help="write the report to a file")
    common.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if any finding is this severe or worse (for CI)")
    common.add_argument("--min-score", type=int, help="exit 1 if the score is below this (for CI)")
    base = argparse.ArgumentParser(add_help=False)
    base.add_argument("--baseline", help="compare tool definitions with this baseline file (rug pull check)")
    base.add_argument("--save-baseline", metavar="FILE", help="save tool fingerprints for later comparison")

    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("server", parents=[common, base], help="start a stdio MCP server and grade its tools")
    s.add_argument("--timeout", type=float, default=20.0)
    s.add_argument("command", nargs=argparse.REMAINDER)
    t = sub.add_parser("tools", parents=[common, base], help="grade a saved tools/list JSON")
    t.add_argument("file")
    c = sub.add_parser("config", parents=[common], help="audit MCP client config files")
    c.add_argument("files", nargs="*")
    src = sub.add_parser("source", parents=[common], help="audit server source code")
    src.add_argument("path")
    src.add_argument("--no-suppress", action="store_true", help="ignore 'mcpscan: ignore' markers in the code")

    args = p.parse_args(argv)
    rep = run(args)
    out = FORMATS[args.format](rep) if args.format != "text" else FORMATS["text"](rep, color=not args.output and sys.stdout.isatty())
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
        print(f"MCPScan: {rep.score}/100 grade {rep.grade}, {len(rep.findings)} findings -> {args.output}")
    else:
        print(out)
    if args.fail_on:
        worst = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f.severity) <= worst for f in rep.findings):
            return 1
    if args.min_score is not None and rep.score < args.min_score:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
