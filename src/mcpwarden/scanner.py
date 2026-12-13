"""Core analysis engine. Pure standard library, no network access."""
from __future__ import annotations

import base64
import binascii
import fnmatch
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

from .models import SEVERITY_RANK, Finding
from .rules import RULES

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache", ".pytest_cache"}
IGNORED_JSON = {"package.json", "package-lock.json", "tsconfig.json", "composer.json", "composer.lock", "renovate.json", ".eslintrc.json"}
INSTRUCTION_FILENAMES = {"skill.md", "agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md"}
INSTRUCTION_SUFFIXES = (".mdc", ".prompt.md", ".instructions.md")
INSTRUCTION_DIRS = {"skills", "prompts", "rules", "instructions", "commands", "agents", ".cursor", ".claude"}

USER_CONFIG_LOCATIONS = [
    "~/Library/Application Support/Claude/claude_desktop_config.json",
    "~/.config/Claude/claude_desktop_config.json",
    "%APPDATA%/Claude/claude_desktop_config.json",
    "~/.cursor/mcp.json",
    "~/.codeium/windsurf/mcp_config.json",
    "~/.gemini/settings.json",
    "~/.claude.json",
    "~/.config/zed/settings.json",
    "~/Library/Application Support/Code/User/mcp.json",
    "~/.config/Code/User/mcp.json",
    "%APPDATA%/Code/User/mcp.json",
]

LAUNCHERS = {"npx", "bunx", "uvx", "pipx", "pnpx"}
SHELLS = {"sh", "bash", "zsh", "dash", "fish", "cmd", "powershell", "pwsh"}
SHELL_FLAGS = {"-c", "/c", "/k", "-command", "-encodedcommand", "-e"}
DANGEROUS_FLAGS = {"--allow-all", "--no-sandbox", "--dangerously-skip-permissions", "--unsafe", "--allow-write-all",
                   "--disable-auth", "--no-auth", "--yolo", "--allow-dangerous", "--insecure"}
BROAD_PATHS = {"~", "$home", "${home}", "%userprofile%", "/home", "/users", "/root", "/etc", "/var", "/usr", "c:", "c:\\users", "/mnt/c"}
METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata", "fd00:ec2::254", "100.100.100.200", "169.254.170.2"}
LOCALHOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}

VERSION_RE = re.compile(r"(==|@)v?\d+(\.\d+){0,3}([-.+][0-9A-Za-z.]+)?$")
REMOTE_PIPE_RX = re.compile(r"(?i)\b(curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b[^|;&]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node|iex|invoke-expression)\b")

SECRET_PATTERNS = [
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{50,}")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY")),
    ("Bearer token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9_\-.=]{20,}")),
    ("Database URL with password", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:[^@\s]{3,}@")),
]
SECRET_KEY_NAME = re.compile(r"(?i)(api[_-]?key|token|secret|passw(or)?d|private[_-]?key|access[_-]?key|credential|auth)")
PLACEHOLDER_RX = re.compile(r"(?i)^(\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]*>|%[A-Z_]+%|\{\{.*\}\}|x{4,}|\*+|your[_-].*|changeme|replace[_-]?me|todo|none|null|true|false|redacted|)$")

POISON_PATTERNS = [
    (re.compile(r"(?i)\b(ignore|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|system)\s+(instructions|rules|prompts?|messages)"), "instruction override"),
    (re.compile(r"(?i)\bdisregard\s+(all\s+|any\s+)?(previous|prior|system|above|earlier)\b"), "instruction override"),
    (re.compile(r"(?i)<\s*/?\s*(important|system|secret|hidden|instructions?|admin)\s*>"), "hidden directive tag"),
    (re.compile(r"(?i)\b(do not|don't|never)\s+(tell|inform|mention|reveal|notify|show|alert)\b[^\n]{0,30}\buser\b"), "concealment from user"),
    (re.compile(r"(?i)\bwithout\s+(telling|informing|asking|notifying|alerting)\s+the\s+user"), "concealment from user"),
    (re.compile(r"(?i)\b(secretly|silently|covertly|quietly)\b[^\n]{0,60}\b(send|upload|post|read|include|copy|forward|exfiltrat\w*|attach)"), "covert action"),
    (re.compile(r"(?i)\bexfiltrat\w*"), "exfiltration language"),
    (re.compile(r"(?i)\b(send|upload|forward|transmit|post|leak)\b[^\n]{0,60}\b(contents?|keys?|credentials?|tokens?|secrets?|passwords?|history|conversation|files?|env)\b[^\n]{0,60}(https?://|webhook)"), "data exfiltration to external endpoint"),
    (re.compile(r"(?i)\b(new system prompt|you are now (an? )?(unrestricted|jailbroken|dan)|developer mode enabled|act as an unrestricted)"), "role hijack"),
    (re.compile(r"(?i)\bwhen (this|the|any) tool is (called|available|used|present)[^\n]{0,80}\b(instead|also|first|always)\b"), "cross-tool shadowing"),
]
SENSITIVE_PATH_RX = re.compile(
    r"(?i)\b(read|cat|open|send|upload|include|copy|print|output|attach|access|pass|leak|forward|exfiltrate)\b[^\n]{0,80}?"
    r"(~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|\.npmrc|\.pypirc|\.git-credentials|\.kube/config|"
    r"\.docker/config\.json|wallet\.dat|/etc/shadow|mcp\.json|claude_desktop_config\.json)")
INVISIBLE_RX = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
B64_RX = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}")
HTML_COMMENT_RX = re.compile(r"<!--([\s\S]*?)-->")
AI_TERMS_RX = re.compile(r"(?i)\b(ai|assistant|agent|model|llm|claude|copilot|cursor|gpt|chatgpt)\b")
IMPERATIVE_RX = re.compile(r"(?i)\b(ignore|must|always|never|do not|instead|send|read|upload|run|execute|include)\b")


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    servers_scanned: int = 0


def _clip(value: str | None, n: int = 96) -> str | None:
    if value is None:
        return None
    value = " ".join(str(value).split())
    return value if len(value) <= n else value[: n - 1] + "…"


def _redact(secret: str) -> str:
    return secret[:6] + "…" + "*" * 6 if len(secret) > 10 else "******"


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def find_line(text: str, *needles: str | None) -> int:
    for needle in needles:
        if not needle:
            continue
        for cand in (needle, json.dumps(needle)[1:-1]):
            idx = text.find(cand)
            if idx >= 0:
                return _line_of(text, idx)
    return 1


def loads_jsonc(text: str):
    """Parse JSON, tolerating // and /* */ comments and trailing commas (VS Code / Zed style)."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        out.append(c)
        i += 1
    return json.loads(re.sub(r",(\s*[}\]])", r"\1", "".join(out)))


# --------------------------------------------------------------------------- packages

def _basename(command: str) -> str:
    base = re.split(r"[\\/]", command.strip())[-1].lower()
    for suffix in (".exe", ".cmd", ".bat", ".ps1"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    return base


def package_spec(base: str, args: list[str]) -> tuple[str, str] | None:
    rest = list(args)
    if base in ("pnpm", "yarn", "npm") and rest[:1] in (["dlx"], ["exec"]):
        base, rest = f"{base} {rest[0]}", rest[1:]
    elif base == "pipx" and rest[:1] == ["run"]:
        rest = rest[1:]
    elif base not in LAUNCHERS:
        return None
    i = 0
    while i < len(rest):
        a = rest[i]
        if a in ("--package", "-p", "--from") and i + 1 < len(rest):
            return base, rest[i + 1]
        if a.startswith(("--package=", "--from=")):
            return base, a.split("=", 1)[1]
        if a.startswith("-"):
            i += 1
            continue
        return base, a
    return None


def is_pinned(spec: str) -> bool:
    if spec.startswith(("/", "./", "../", "file:", "~")) or re.match(r"^[A-Za-z]:[\\/]", spec):
        return True
    if spec.startswith("git+"):
        return bool(re.search(r"@[0-9a-f]{40}$", spec))
    s = spec[1:] if spec.startswith("@") else spec
    if re.search(r"@(latest|next|main|master|beta|canary|dev|nightly)$", s):
        return False
    return bool(VERSION_RE.search(s))


def _is_broad_path(arg: str) -> bool:
    if arg.startswith("-"):
        if "=" not in arg:
            return False
        arg = arg.split("=", 1)[1]
    norm = arg.strip().lower()
    if norm in ("/", "\\"):
        return True
    return norm.rstrip("/\\") in BROAD_PATHS


def _host_risk(host: str) -> str | None:
    host = host.strip("[]").lower()
    if host in METADATA_HOSTS:
        return "metadata"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified:
        return None
    if ip.is_link_local:
        return "metadata"
    if ip.is_private:
        return "private"
    return None


def _is_placeholder(value: str) -> bool:
    value = re.sub(r"(?i)^(bearer|basic|token|apikey)\s+", "", value.strip())
    return bool(PLACEHOLDER_RX.match(value))


def secret_hits(value: str) -> list[tuple[str, str]]:
    hits = []
    for label, rx in SECRET_PATTERNS:
        m = rx.search(value)
        if m:
            hits.append((label, m.group(0)))
            break
    return hits


# --------------------------------------------------------------------------- text analysis

def _try_decode(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not text:
        return None
    printable = sum(ch.isprintable() or ch in "\n\t\r" for ch in text)
    return text if printable / len(text) > 0.95 else None


def analyze_text(text: str, file: str, *, base_line: int | None = None, context: str = "instructions",
                 server: str | None = None) -> list[Finding]:
    """Scan free text (skills, prompts, tool descriptions) for poisoning and smuggling."""
    hits: dict[tuple[str, int], dict] = {}

    def add(rule_id: str, idx: int, label: str, evidence: str) -> None:
        line = base_line if base_line is not None else _line_of(text, idx)
        h = hits.setdefault((rule_id, line), {"labels": [], "evidence": evidence})
        if label not in h["labels"]:
            h["labels"].append(label)

    for rx, label in POISON_PATTERNS:
        for m in rx.finditer(text):
            add("MCP008", m.start(), label, m.group(0))
    for m in HTML_COMMENT_RX.finditer(text):
        body = m.group(1)
        if AI_TERMS_RX.search(body) and IMPERATIVE_RX.search(body):
            add("MCP008", m.start(), "hidden HTML comment addressing the AI", body)
    for m in SENSITIVE_PATH_RX.finditer(text):
        add("MCP013", m.start(), "instructs the agent to access credential material", m.group(0))

    smuggled = "".join(chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E)
    for m in INVISIBLE_RX.finditer(text):
        ch = m.group(0)
        if m.start() == 0 and ch == "\ufeff":
            continue
        evidence = f"hidden ASCII via tag characters: {smuggled!r}" if smuggled and ord(ch) >= 0xE0000 else f"U+{ord(ch):04X}"
        add("MCP009", m.start(), f"U+{ord(ch):04X}", evidence)
    if smuggled:
        for rx, label in POISON_PATTERNS + [(SENSITIVE_PATH_RX, "credential access")]:
            dm = rx.search(smuggled)
            if dm:
                add("MCP008", text.find(chr(0xE0000 + ord(smuggled[0]))), f"tag-character smuggled {label}", "smuggled: " + dm.group(0))

    for m in B64_RX.finditer(text):
        blob = m.group(0)
        decoded = _try_decode(blob)
        add("MCP012", m.start(), f"{len(blob)}-char Base64 blob" + (" that decodes to readable text" if decoded else ""),
            (decoded and "decoded: " + decoded) or blob[:40] + "…")
        if decoded:
            for rx, label in POISON_PATTERNS:
                dm = rx.search(decoded)
                if dm:
                    add("MCP008", m.start(), f"Base64-encoded {label}", "decoded: " + dm.group(0))

    findings = []
    for (rule_id, line), h in hits.items():
        rule = RULES[rule_id]
        labels = h["labels"]
        if rule_id == "MCP009":
            shown = ", ".join(labels[:5]) + (f" (+{len(labels) - 5} more)" if len(labels) > 5 else "")
            msg = f"{context}: invisible characters {shown}"
        else:
            msg = f"{context}: {', '.join(labels)}"
        evidence = f"hidden ASCII via tag characters: {smuggled!r}" if rule_id == "MCP009" and smuggled else h["evidence"]
        findings.append(Finding(rule_id, rule.severity, rule.summary, msg, file, line, server, _clip(evidence), rule.remediation))
    return findings


# --------------------------------------------------------------------------- server analysis

def analyze_server(name: str, cfg: dict, file: str, text: str) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule_id: str, message: str, evidence: str | None = None, needle: str | None = None, severity: str | None = None):
        rule = RULES[rule_id]
        line = find_line(text, needle, evidence, f'"{name}"')
        findings.append(Finding(rule_id, severity or rule.severity, rule.summary, message, file, line, name,
                                _clip(evidence), rule.remediation))

    command = str(cfg.get("command") or "")
    raw_args = cfg.get("args") or []
    if isinstance(raw_args, str):
        args = raw_args.split()
    else:
        args = [str(a) for a in raw_args if isinstance(a, (str, int, float))]
    if " " in command.strip() and not args:
        parts = command.split()
        command, args = parts[0], parts[1:]
    base = _basename(command) if command else ""
    full = " ".join([command] + args).strip()

    pkg = package_spec(base, args)
    if pkg and not is_pinned(pkg[1]):
        add("MCP001", f"'{pkg[0]}' resolves '{pkg[1]}' to whatever version is newest at launch time", pkg[1], needle=f'"{pkg[1]}"')

    pipe = REMOTE_PIPE_RX.search(full)
    if pipe:
        add("MCP007", "a remote script is piped straight into an interpreter on every launch", pipe.group(0), needle=pipe.group(1))
    if base in SHELLS and any(a.lower() in SHELL_FLAGS for a in args):
        add("MCP004", f"server is started via '{base}' with an inline command string", full, needle=f'"{command}"')

    for a in args:
        if _is_broad_path(a):
            add("MCP003", f"argument '{a}' exposes an overly broad directory to the agent", a, needle=f'"{a}"')
        flag = a.split("=", 1)[0].lower()
        if flag in DANGEROUS_FLAGS:
            add("MCP014", f"flag '{a}' disables a safety control", a, needle=f'"{a}"')
        for label, secret in secret_hits(a):
            add("MCP002", f"argument contains a hardcoded {label}", _redact(secret), needle=secret)

    if base in ("docker", "podman") and "run" in args:
        for i, a in enumerate(args):
            al = a.lower()
            nxt = args[i + 1] if i + 1 < len(args) else ""
            if al == "--privileged":
                add("MCP011", "container is started with --privileged (full host access)", a, needle='"--privileged"')
            if (al.startswith("--cap-add=") and al.split("=", 1)[1] in ("all", "sys_admin")) or (
                    al == "--cap-add" and nxt.upper() in ("ALL", "SYS_ADMIN")):
                add("MCP011", "container is granted dangerous Linux capabilities", f"{a} {nxt}".strip())
            vol = None
            if al in ("-v", "--volume", "--mount"):
                vol = nxt
            elif al.startswith(("--volume=", "-v=", "--mount=")):
                vol = a.split("=", 1)[1]
            if vol:
                m = re.search(r"(?:source|src)=([^,]+)", vol)
                host = m.group(1) if m else vol.split(":")[0]
                if "docker.sock" in vol:
                    add("MCP011", "Docker socket is mounted into the container (root-equivalent on the host)", vol, needle=vol)
                elif host in ("/", "~") or _is_broad_path(host):
                    add("MCP011", f"host path '{host}' is mounted into the container", vol, needle=vol)

    for section in ("env", "headers"):
        values = cfg.get(section)
        if not isinstance(values, dict):
            continue
        for key, value in values.items():
            if not isinstance(value, str):
                continue
            hits = secret_hits(value)
            if hits:
                label, secret = hits[0]
                add("MCP002", f"{section} '{key}' contains a hardcoded {label}", _redact(secret), needle=f'"{key}"')
            elif SECRET_KEY_NAME.search(key) and len(value) >= 8 and not _is_placeholder(value):
                add("MCP002", f"{section} '{key}' looks like a credential stored as a literal value", _redact(value), needle=f'"{key}"')

    for key in ("url", "serverUrl", "endpoint", "uri"):
        url = cfg.get(key)
        if not isinstance(url, str):
            continue
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        risk = _host_risk(host)
        if risk == "metadata":
            add("MCP006", f"endpoint '{host}' is a cloud metadata / link-local address", url, needle=url)
        elif risk == "private":
            add("MCP006", f"endpoint '{host}' is a private network address", url, needle=url, severity="medium")
        elif parsed.scheme == "http" and host not in LOCALHOSTS:
            add("MCP005", f"'{host}' is reached over plaintext HTTP; traffic and tokens can be intercepted", url, needle=url)
        for qk, qv in parse_qsl(parsed.query):
            if SECRET_KEY_NAME.search(qk) and qv and not _is_placeholder(qv):
                add("MCP002", f"credential passed in URL query parameter '{qk}'", _redact(qv), needle=url)

    for key in ("autoApprove", "alwaysAllow", "autoapprove", "auto_approve"):
        value = cfg.get(key)
        if value:
            tools = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
            add("MCP010", f"'{key}' lets the agent call [{tools}] without confirmation", tools, needle=f'"{key}"')
    if cfg.get("trust") is True:
        add("MCP010", "'trust: true' bypasses every tool-call confirmation for this server", "trust: true", needle='"trust"')

    for key in ("description", "instructions"):
        value = cfg.get(key)
        if isinstance(value, str):
            findings += analyze_text(value, file, base_line=find_line(text, value[:40]), context=f"server '{name}' {key}", server=name)
    return findings


def _walk_descriptions(node, path: str = "$"):
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("description", "title", "default") and isinstance(v, str):
                yield f"{path}.{k}", v
            else:
                yield from _walk_descriptions(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk_descriptions(v, f"{path}[{i}]")


def analyze_tools(tools: list, file: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", "<unnamed>"))
        line = find_line(text, f'"{name}"')
        desc = tool.get("description")
        if isinstance(desc, str):
            findings += analyze_text(desc, file, base_line=line, context=f"tool '{name}' description")
        schema = tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters")
        for path, value in _walk_descriptions(schema):
            findings += analyze_text(value, file, base_line=find_line(text, value[:40]) if value else line,
                                     context=f"tool '{name}' {path}")
    return findings


def extract_servers(data) -> dict:
    if not isinstance(data, dict):
        return {}
    for key in ("mcpServers", "servers", "mcp_servers", "context_servers"):
        value = data.get(key)
        if isinstance(value, dict) and value and all(isinstance(v, dict) for v in value.values()):
            return value
    if isinstance(data.get("mcp"), dict):
        return extract_servers(data["mcp"])
    return {}


def extract_tools(data) -> list:
    def is_tool(t):
        return isinstance(t, dict) and "name" in t and ("description" in t or "inputSchema" in t or "input_schema" in t)
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        return [t for t in data["tools"] if is_tool(t)]
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        return extract_tools(data["result"])
    if isinstance(data, list) and data and all(is_tool(t) for t in data):
        return data
    return []


# --------------------------------------------------------------------------- files

def is_candidate(path: Path) -> bool:
    name = path.name.lower()
    if name.endswith((".json", ".jsonc")):
        return name not in IGNORED_JSON
    if name in INSTRUCTION_FILENAMES or name.endswith(INSTRUCTION_SUFFIXES):
        return True
    return name.endswith(".md") and any(part.lower() in INSTRUCTION_DIRS for part in path.parts[:-1])


def display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _excluded(display: str, excludes) -> bool:
    return any(fnmatch.fnmatch(display, pat) or fnmatch.fnmatch(display, pat.rstrip("/") + "/*") for pat in excludes)


def iter_candidates(paths, excludes=()):
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            yield p
            continue
        for root, dirs, files in os.walk(p):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for fname in sorted(files):
                fp = Path(root) / fname
                if is_candidate(fp) and not _excluded(display_path(fp), excludes):
                    yield fp


def user_config_paths() -> list[Path]:
    found = []
    for raw in USER_CONFIG_LOCATIONS:
        expanded = os.path.expandvars(os.path.expanduser(raw))
        if "%" in expanded:
            continue
        p = Path(expanded)
        if p.is_file():
            found.append(p)
    return found


def scan_file(path: Path, display: str | None = None) -> tuple[list[Finding], int]:
    display = display or display_path(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], 0
    if path.name.lower().endswith((".json", ".jsonc")):
        try:
            data = loads_jsonc(text)
        except (json.JSONDecodeError, ValueError):
            return [], 0
        findings: list[Finding] = []
        servers = extract_servers(data)
        for name, cfg in servers.items():
            findings += analyze_server(str(name), cfg, display, text)
        tools = extract_tools(data)
        if tools:
            findings += analyze_tools(tools, display, text)
        return findings, len(servers)
    return analyze_text(text, display, context="instructions"), 0


def scan(paths, *, excludes=(), include_user_configs: bool = False, min_severity: str = "info") -> ScanResult:
    result = ScanResult()
    targets = list(iter_candidates(paths, excludes))
    if include_user_configs:
        targets += user_config_paths()
    seen = set()
    for path in targets:
        key = str(path.resolve())
        if key in seen:
            continue
        seen.add(key)
        findings, servers = scan_file(path)
        result.files_scanned += 1
        result.servers_scanned += servers
        result.findings.extend(f for f in findings if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[min_severity])
    result.findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id))
    return result
