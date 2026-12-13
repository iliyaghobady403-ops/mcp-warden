import json
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"

from mcpwarden.scanner import scan, scan_file  # noqa: E402


def scan_config(servers: dict, name: str = "mcp.json"):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / name
        p.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")
        findings, _ = scan_file(p, name)
        return findings


def scan_text_file(text: str, name: str = "SKILL.md"):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / name
        p.write_text(text, encoding="utf-8")
        findings, _ = scan_file(p, name)
        return findings


def ids(findings):
    return {f.rule_id for f in findings}
