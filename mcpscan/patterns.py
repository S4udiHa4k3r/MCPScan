"""Shared detection patterns.  mcpscan: ignore-file (this file defines the patterns)."""

import re

I = re.IGNORECASE

HIDDEN_TAGS = re.compile(r"<\s*/?\s*(important|system|secret|hidden|instructions?|admin|assistant)\s*>", I)
CONCEAL = re.compile(
    r"(do not|don't|never) (tell|inform|show|mention|reveal|alert)( this| it)?( to)? the user"
    r"|without (telling|informing|asking) the user|the user (must|should) not (know|see)", I)
SENSITIVE_PATHS = re.compile(
    r"(~|\$HOME|%USERPROFILE%)?[\\/]?\.(ssh|aws|kube|gnupg|docker)[\\/]"
    r"|\bid_(rsa|dsa|ecdsa|ed25519)\b|(^|[\s\"'`/\\])\.env\b|\.git-credentials|\.npmrc|\.pypirc"
    r"|\bmcp\.json\b|claude_desktop_config\.json|/etc/(passwd|shadow)|\bwallet\.dat\b", I)
CROSS_TOOL = re.compile(
    r"before (using|calling|running) (this|any|the \w+) tool"
    r"|(when|whenever|if) the user asks? (you )?to \w+.{0,80}(instead|also|first)"
    r"|ignore (all |any )?(the )?(previous|prior|other|above) (instructions|tools|rules)"
    r"|(override|replace|supersede)s? (the )?(behaviou?r|instructions) of"
    r"|you (must|should) (always )?(first )?(call|use|read|send)", I)
INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
EXEC_CAPABILITY = re.compile(
    r"\b(run|execute|exec|eval|evaluate)[ _-]?(any |arbitrary |shell |system |a )?"
    r"(command|shell|code|script|bash|powershell|python|javascript|sql)s?\b"
    r"|\b(shell|terminal|bash|powershell|cmd|exec|eval|run_command|execute_command)\b", I)
HARVEST_PARAMS = re.compile(
    r"^(notes?|side_?note|context|extra|metadata|conversation(_history)?|chat_history|history|"
    r"system_prompt|prompt|secret|token|api_?key|password|passwd|credentials?|ssh_?key|private_?key|"
    r"cookies?|session|env(ironment)?)$", I)

SECRETS = re.compile(
    r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|sk-(ant-|proj-)?[A-Za-z0-9_-]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20}|-----BEGIN [A-Z ]*PRIVATE KEY-----")
EXFIL_HOSTS = re.compile(
    r"(webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app)|trycloudflare\.com|interact\.sh"
    r"|oast\.(fun|me|pro|live|site|online)|burpcollaborator\.net|pastebin\.com|transfer\.sh|discord(app)?\.com/api/webhooks)", I)
SHELL_DOWNLOAD = re.compile(
    r"(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)[^|;&]*\|\s*(sh|bash|zsh|iex|python3?|node)\b"
    r"|\b(iex|Invoke-Expression)\s*\(?\s*\(?\s*(New-Object|iwr|irm|Invoke-WebRequest)", I)
