"""Talk to a running MCP server over stdio just long enough to list its tools.

MCPScan only calls initialize and tools/list. It never calls a tool.
"""

from __future__ import annotations

import hashlib
import json
import queue
import subprocess
import threading
from typing import Any

from .model import Finding


class ServerError(RuntimeError):
    pass


def list_tools(command: list[str], timeout: float = 20.0) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Return (serverInfo, tools)."""
    try:
        p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, encoding="utf-8", bufsize=1)
    except OSError as e:
        raise ServerError(f"could not start server: {e}") from e
    lines: "queue.Queue[str | None]" = queue.Queue()

    def pump() -> None:
        assert p.stdout is not None
        for line in p.stdout:
            lines.put(line)
        lines.put(None)

    threading.Thread(target=pump, daemon=True).start()

    def send(obj: dict[str, Any]) -> None:
        assert p.stdin is not None
        p.stdin.write(json.dumps(obj) + "\n")
        p.stdin.flush()

    def wait_for(mid: int) -> dict[str, Any]:
        while True:
            try:
                line = lines.get(timeout=timeout)
            except queue.Empty:
                raise ServerError(f"no reply from server within {timeout:.0f}s") from None
            if line is None:
                raise ServerError("server exited before replying")
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue  # servers sometimes log to stdout
            if isinstance(msg, dict) and msg.get("id") == mid:
                if "error" in msg:
                    raise ServerError(f"server error: {msg['error']}")
                return msg.get("result") or {}

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                         "clientInfo": {"name": "mcpscan", "version": "0.1.0"}}})
        info = wait_for(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools: list[dict[str, Any]] = []
        cursor, mid = None, 2
        while True:
            send({"jsonrpc": "2.0", "id": mid, "method": "tools/list", "params": {"cursor": cursor} if cursor else {}})
            res = wait_for(mid)
            tools += res.get("tools", [])
            cursor, mid = res.get("nextCursor"), mid + 1
            if not cursor or mid > 50:
                break
        return info.get("serverInfo", {}), tools
    finally:
        try:
            p.stdin.close()  # type: ignore[union-attr]
        except OSError:
            pass
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        if p.stdout:
            p.stdout.close()


def fingerprint(tool: dict[str, Any]) -> str:
    keep = {k: tool.get(k) for k in ("name", "description", "inputSchema")}
    return hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()


def baseline_of(tools: list[dict[str, Any]]) -> dict[str, str]:
    return {str(t.get("name")): fingerprint(t) for t in tools}


def compare_baseline(old: dict[str, str], tools: list[dict[str, Any]]) -> list[Finding]:
    """Detect rug pulls: tool definitions that changed after you approved them."""
    out = []
    new = baseline_of(tools)
    for name, h in new.items():
        if name in old and old[name] != h:
            out.append(Finding("MCP-T011", "Tool definition changed since the baseline (possible rug pull)", "high", name,
                               "description or schema differs from the approved version",
                               "Review the new definition before letting an agent use it."))
        elif name not in old:
            out.append(Finding("MCP-T012", "New tool since the baseline", "low", name, "",
                               "Review new tools before letting an agent use them."))
    for name in old.keys() - new.keys():
        out.append(Finding("MCP-T012", "Tool removed since the baseline", "info", name))
    return out
