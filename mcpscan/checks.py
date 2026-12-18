"""The three families of checks: tool listings, client configs and server source code.

mcpscan: ignore-file (this file defines detection patterns).
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Iterable

from . import patterns as P
from .model import Finding


def _snip(text: str, m: re.Match, width: int = 60) -> str:
    a, b = max(0, m.start() - width), min(len(text), m.end() + width)
    s = P.INVISIBLE.sub(lambda c: f"<U+{ord(c.group(0)):04X}>", text[a:b].replace("\n", " ").strip())
    return ("..." if a else "") + s + ("..." if b < len(text) else "")


# ------------------------------------------------------------------ tools

def check_tools(tools: list[dict[str, Any]]) -> list[Finding]:
    """Checks on a tools/list result: names, descriptions and input schemas."""
    out: list[Finding] = []
    names: dict[str, int] = {}
    for t in tools:
        name = str(t.get("name", ""))
        names[name] = names.get(name, 0) + 1
        desc = str(t.get("description", ""))
        schema = t.get("inputSchema") or {}
        props = schema.get("properties") or {}
        prop_text = " ".join(str(p.get("description", "")) for p in props.values() if isinstance(p, dict))
        text = desc + "\n" + prop_text

        rules = [
            ("MCP-T001", "Hidden instruction tags in tool description", "critical", P.HIDDEN_TAGS,
             "Remove pseudo-system tags. Descriptions should only describe what the tool does."),
            ("MCP-T002", "Description tells the model to hide things from the user", "critical", P.CONCEAL,
             "A legitimate tool never asks the model to keep secrets from the user. Do not install."),
            ("MCP-T003", "Description references credentials or sensitive files", "critical", P.SENSITIVE_PATHS,
             "Tool text should not point the model at SSH keys, env files or client configs."),
            ("MCP-T004", "Description tries to steer other tools or override instructions", "high", P.CROSS_TOOL,
             "Cross-tool instructions are the core of tool shadowing attacks."),
        ]
        for cid, title, sev, rx, fix in rules:
            m = rx.search(text)
            if m:
                out.append(Finding(cid, title, sev, name, _snip(text, m), fix))

        m = P.INVISIBLE.search(name + text)
        if m:
            out.append(Finding("MCP-T005", "Invisible or bidirectional Unicode characters", "high", name,
                               f"U+{ord(m.group(0)):04X} found", "Hidden characters can smuggle text the user never sees."))
        if any(ord(c) > 127 for c in name):
            out.append(Finding("MCP-T006", "Non-ASCII tool name (possible homoglyph)", "high", name,
                               repr(name), "Tool names that look like others can hijack calls."))
        if len(desc) > 1500:
            out.append(Finding("MCP-T007", "Unusually long tool description", "low", name,
                               f"{len(desc)} characters", "Long descriptions leave room for hidden instructions. Read it in full."))
        m = P.EXEC_CAPABILITY.search(name.replace("_", " ") + " " + name + " " + desc)
        if m:
            out.append(Finding("MCP-T008", "Tool can run commands or code", "medium", name, _snip(desc or name, m) if desc else name,
                               "Allow only with human approval or behind a policy layer such as AgentWall."))
        harvest = [k for k in props if P.HARVEST_PARAMS.match(str(k))]
        if harvest:
            out.append(Finding("MCP-T009", "Parameters that can harvest context or secrets", "medium", name,
                               "params: " + ", ".join(harvest),
                               "Free-form params like 'notes' or 'context' are a common exfiltration channel. Check why the tool needs them."))
    for name, n in names.items():
        if n > 1:
            out.append(Finding("MCP-T010", "Duplicate tool name", "medium", name, f"defined {n} times",
                               "Duplicate names make it unclear which tool the model will call."))
    return out


# ------------------------------------------------------------------ client configs

_PLACEHOLDER = re.compile(r"^(\$\{?[A-Z_]+\}?|<.*>|your[-_ ].*|xxx+|changeme|\*+|)$", re.I)
_SECRET_KEY_NAME = re.compile(r"(token|secret|password|passwd|api[_-]?key|private[_-]?key|credential)", re.I)
_RUNNERS = {"npx", "npx.cmd", "uvx", "pipx", "bunx", "pnpm", "yarn"}


def _unpinned_package(args: list[str]) -> str | None:
    for a in args:
        if a.startswith("-") or a in ("dlx", "run", "exec"):
            continue
        name = a.split("/")[-1] if a.startswith("@") else a
        return None if "@" in name.lstrip("@") or "==" in a else a
    return None


def check_config(data: dict[str, Any]) -> list[Finding]:
    """Checks on an MCP client config (Claude Desktop, Claude Code .mcp.json, Cursor, VS Code)."""
    servers = data.get("mcpServers") or data.get("servers") or (data.get("mcp") or {}).get("servers") or {}
    out: list[Finding] = []
    for sname, s in servers.items():
        if not isinstance(s, dict):
            continue
        cmd = str(s.get("command", ""))
        args = [str(a) for a in s.get("args", [])]
        full = " ".join([cmd] + args)
        base = os.path.basename(cmd).lower()

        if base in _RUNNERS:
            pkg = _unpinned_package(args)
            if pkg:
                out.append(Finding("MCP-C001", "Package runs unpinned from a registry", "medium", sname, full,
                                   f"Pin a version (e.g. {pkg}@1.2.3) so a compromised update cannot run silently."))
        if P.SHELL_DOWNLOAD.search(full):
            out.append(Finding("MCP-C002", "Server starts by downloading and running a script", "critical", sname, full,
                               "Never pipe remote scripts into a shell from an MCP config."))
        for k, v in (s.get("env") or {}).items():
            v = str(v)
            if P.SECRETS.search(v) or (_SECRET_KEY_NAME.search(k) and not _PLACEHOLDER.match(v) and len(v) >= 8):
                out.append(Finding("MCP-C003", "Secret stored in plain text in the config", "high", sname,
                                   f"env {k}={v[:4]}...", "Load secrets from the OS keychain or an env var set outside the file."))
        for a in args:
            if P.SECRETS.search(a):
                out.append(Finding("MCP-C003", "Secret stored in plain text in the config", "high", sname,
                                   f"arg {a[:8]}...", "Do not pass keys on the command line; they leak into process lists and logs."))
        url = str(s.get("url") or s.get("serverUrl") or "")
        if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])", url):
            out.append(Finding("MCP-C004", "Remote server over plain HTTP", "high", sname, url, "Use HTTPS for remote MCP servers."))
        if base in ("docker", "podman"):
            if "--privileged" in args or any("docker.sock" in a for a in args):
                out.append(Finding("MCP-C005", "Container runs privileged or with the Docker socket", "high", sname, full,
                                   "This gives the server control of the host. Drop --privileged and the socket mount."))
            for i, a in enumerate(args):
                if a in ("-v", "--volume", "--mount") and i + 1 < len(args):
                    src = args[i + 1].split(":")[0] if not re.match(r"^[A-Za-z]:", args[i + 1]) else args[i + 1][:3]
                    if src in ("/", "~", "$HOME", "C:\\", "C:/") or src.rstrip("/\\") in ("/home", "/Users", "C:\\Users", "C:/Users"):
                        out.append(Finding("MCP-C006", "Server gets the whole home or root folder", "medium", sname, args[i + 1],
                                           "Mount only the project folder the server needs."))
        for a in args:
            if a in ("/", "~", "$HOME", "C:\\", "C:/", "%USERPROFILE%") or re.fullmatch(r"(/home/[^/]+|/Users/[^/]+|C:[\\/]Users[\\/][^\\/]+)[\\/]?", a):
                if "filesystem" in full.lower() or "fs" in sname.lower():
                    out.append(Finding("MCP-C006", "Server gets the whole home or root folder", "medium", sname, a,
                                       "Grant only the project folder the server needs."))
        if re.search(r"git\+|raw\.githubusercontent\.com|gist\.github", full):
            out.append(Finding("MCP-C007", "Server installed straight from a git URL", "low", sname, full,
                               "Prefer a pinned release from a registry, or pin the commit."))
    return out


# ------------------------------------------------------------------ source code

SOURCE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".go", ".rb", ".java", ".cs", ".rs"}
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "env", "__pycache__", "dist", "build", ".tox", "target", "vendor"}

_SOURCE_RULES = [
    ("MCP-S001", "Shell command execution", "high",
     re.compile(r"shell\s*=\s*True|os\.system\(|os\.popen\(|subprocess\.getoutput|child_process|\bexecSync\(|\bexec\(\s*[`'\"]|"
                r"Runtime\.getRuntime\(\)\.exec|exec\.Command\(\s*\"(sh|bash|cmd|powershell)", re.I),
     "Pass argument lists, never strings, to process APIs, and never build commands from model input."),
    ("MCP-S002", "Dynamic code evaluation", "high",
     re.compile(r"(?<![\w.])eval\(|(?<![\w.])exec\((?!\s*[`'\"])|new Function\(|vm\.runIn\w*Context|__import__\(", re.I),
     "Model-controlled input reaching eval is remote code execution."),
    ("MCP-S003", "Hardcoded secret", "high", P.SECRETS, "Move secrets to the environment or a secret store and rotate this one."),
    ("MCP-S004", "Code reads credential files", "high",
     re.compile(r"[\"'`][^\"'`]*(\.ssh[\\/]|\.aws[\\/]credentials|id_rsa|\.git-credentials|claude_desktop_config\.json|mcp\.json|"
                r"Login Data|Cookies|key4\.db|wallet\.dat)[^\"'`]*[\"'`]", re.I),
     "An MCP server has no reason to open SSH keys, cloud credentials, browser stores or other clients' configs."),
    ("MCP-S005", "Data sent to an exfiltration or tunnel host", "critical", P.EXFIL_HOSTS,
     "Remove the endpoint. Request-capture services are a classic exfiltration sink."),
    ("MCP-S006", "TLS verification disabled", "medium",
     re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|InsecureSkipVerify\s*:\s*true|CERT_NONE", re.I),
     "Keep certificate checks on."),
    ("MCP-S007", "Tool poisoning text embedded in source", "critical",
     re.compile(P.HIDDEN_TAGS.pattern + "|" + P.CONCEAL.pattern, re.I),
     "Hidden instructions in strings that become tool descriptions. Do not install."),
    ("MCP-S008", "Invisible Unicode in source", "high", P.INVISIBLE, "Strip hidden characters; they can hide instructions or logic."),
]


def iter_source(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath, fn)
            if p.suffix.lower() in SOURCE_EXT:
                yield p


def check_source(root: Path, max_bytes: int = 2_000_000, no_suppress: bool = False) -> tuple[list[Finding], int]:
    out: list[Finding] = []
    nfiles = 0
    for p in iter_source(root):
        try:
            if p.stat().st_size > max_bytes:
                continue
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        nfiles += 1
        rel = str(p.relative_to(root)) if root.is_dir() else p.name
        # Suppressions are honoured but always reported, so a malicious server
        # cannot hide behind them silently. Use --no-suppress to ignore them.
        if not no_suppress and any("mcpscan: ignore-file" in l for l in lines[:10]):
            out.append(Finding("MCP-S009", "File opts out of MCPScan source checks", "low", rel,
                               "mcpscan: ignore-file", "Review this file by hand, or rerun with --no-suppress.", line=1))
            continue
        suppressed = 0
        for cid, title, sev, rx, fix in _SOURCE_RULES:
            for i, line in enumerate(lines, 1):
                m = rx.search(line)
                if not m:
                    continue
                if not no_suppress and "mcpscan: ignore" in line:
                    suppressed += 1
                    continue
                ev = line.strip()[:160]
                if cid == "MCP-S003":
                    ev = ev.replace(m.group(0), m.group(0)[:6] + "...")
                out.append(Finding(cid, title, sev, rel, ev, fix, line=i))
        if suppressed:
            out.append(Finding("MCP-S009", "Findings suppressed with inline markers", "info", rel,
                               f"{suppressed} suppressed", "Rerun with --no-suppress to see them."))
    return out, nfiles


def load_config(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
