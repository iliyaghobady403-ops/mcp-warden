from __future__ import annotations

import json

from . import HOMEPAGE, TOOL_NAME, __version__
from .models import SEVERITIES, SEVERITY_RANK
from .rules import RULES

RESET = "\033[0m"
STYLE = {
    "critical": "\033[1;97;41m", "high": "\033[1;91m", "medium": "\033[1;93m", "low": "\033[1;96m", "info": "\033[2m",
    "dim": "\033[2m", "bold": "\033[1m", "ok": "\033[1;92m", "brand": "\033[1;95m", "path": "\033[94m",
}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def counts(result) -> dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in result.findings:
        c[f.severity] += 1
    return c


def failing(result, fail_on: str) -> list:
    if fail_on == "none":
        return []
    return [f for f in result.findings if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[fail_on]]


def render_text(result, color: bool = True, fail_on: str = "high") -> str:
    def c(style: str, s: str) -> str:
        return f"{STYLE[style]}{s}{RESET}" if color else s

    out = [c("brand", "◆ mcp-warden") + c("dim", f" v{__version__}  ·  MCP & AI-agent configuration auditor"),
           c("dim", f"  scanned {result.files_scanned} file(s) · {result.servers_scanned} MCP server(s)"), ""]
    if not result.findings:
        out.append(c("ok", "✔ No issues found. Your agent configuration looks clean."))
        return "\n".join(out) + "\n"
    for f in result.findings:
        label = f"{f.severity.upper():<8}"
        badge = c(f.severity, f" {label} ") if f.severity == "critical" else c(f.severity, f" {label} ")
        where = c("path", f"{f.file}:{f.line}")
        server = c("dim", f"  [{f.server}]") if f.server else ""
        out.append(f"{badge} {c('bold', f.rule_id)} {RULES[f.rule_id].name:<26} {where}{server}")
        out.append(f"           {f.message}")
        if f.evidence:
            out.append(c("dim", f"           → {f.evidence}"))
    out.append("")
    out.append(c("bold", "How to fix"))
    for rid in sorted({f.rule_id for f in result.findings}):
        out.append(f"  {c('bold', rid)}  {RULES[rid].remediation.replace(chr(96), '')}")
    out.append("")
    n = counts(result)
    parts = [c(s, f"{n[s]} {s}") for s in reversed(SEVERITIES) if n[s]]
    out.append(c("bold", f"{len(result.findings)} finding(s): ") + c("dim", " · ").join(parts))
    bad = failing(result, fail_on)
    if bad:
        out.append(c("high", f"✖ {len(bad)} finding(s) at or above '{fail_on}' — failing the check"))
    else:
        out.append(c("ok", f"✔ nothing at or above '{fail_on}'"))
    return "\n".join(out) + "\n"


def render_json(result) -> str:
    return json.dumps({
        "tool": TOOL_NAME, "version": __version__,
        "summary": {"files_scanned": result.files_scanned, "servers_scanned": result.servers_scanned,
                    "total": len(result.findings), "by_severity": counts(result)},
        "findings": [f.to_dict() for f in result.findings],
    }, indent=2, ensure_ascii=False) + "\n"


def _md(s) -> str:
    return str(s or "").replace("|", "\\|").replace("\n", " ")


def render_markdown(result) -> str:
    n = counts(result)
    lines = [f"# {TOOL_NAME} report", "",
             f"Scanned **{result.files_scanned}** file(s) and **{result.servers_scanned}** MCP server(s). "
             f"Found **{len(result.findings)}** issue(s): " + ", ".join(f"{n[s]} {s}" for s in reversed(SEVERITIES) if n[s]), ""]
    if not result.findings:
        lines.append("✅ No issues found.")
        return "\n".join(lines) + "\n"
    lines += ["| Severity | Rule | Location | Server | Finding |", "|---|---|---|---|---|"]
    for f in result.findings:
        lines.append(f"| {f.severity.upper()} | {f.rule_id} {RULES[f.rule_id].name} | `{_md(f.file)}:{f.line}` | "
                     f"{_md(f.server or '—')} | {_md(f.message)} |")
    lines += ["", "## Remediation", ""]
    for rid in sorted({f.rule_id for f in result.findings}):
        lines.append(f"- **{rid} {RULES[rid].name}** — {RULES[rid].remediation}")
    return "\n".join(lines) + "\n"


def render_sarif(result) -> str:
    rules = [{
        "id": r.id, "name": r.name,
        "shortDescription": {"text": r.summary}, "fullDescription": {"text": r.summary},
        "help": {"text": r.remediation, "markdown": r.remediation},
        "helpUri": f"{HOMEPAGE}#rules",
        "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
        "properties": {"security-severity": SECURITY_SEVERITY[r.severity], "tags": ["security", "mcp", "ai-agent"]},
    } for r in RULES.values()]
    index = {r.id: i for i, r in enumerate(RULES.values())}
    results = [{
        "ruleId": f.rule_id, "ruleIndex": index[f.rule_id], "level": SARIF_LEVEL[f.severity],
        "message": {"text": f.message + (f" (evidence: {f.evidence})" if f.evidence else "")},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}, "region": {"startLine": max(1, f.line)}}}],
        "partialFingerprints": {"mcpWarden/v1": f.fingerprint},
        "properties": {"severity": f.severity, "server": f.server},
    } for f in result.findings]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": TOOL_NAME, "version": __version__, "semanticVersion": __version__,
                                      "informationUri": HOMEPAGE, "rules": rules}},
                  "results": results}],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


RENDERERS = {"json": render_json, "markdown": render_markdown, "sarif": render_sarif}
