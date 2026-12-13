from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .models import SEVERITIES
from .reporters import RENDERERS, failing, render_text
from .rules import RULES
from .scanner import scan


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-warden",
        description="Audit MCP server configs, agent skills and tool schemas for tool poisoning, secrets and supply-chain risk.")
    p.add_argument("paths", nargs="*", help="files or directories to scan (default: current directory)")
    p.add_argument("-f", "--format", choices=["text", "json", "markdown", "sarif"], default="text")
    p.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    p.add_argument("--fail-on", choices=SEVERITIES + ["none"], default="high",
                   help="exit 1 when a finding at or above this severity exists (default: high)")
    p.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide findings below this severity")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip paths matching a glob (repeatable)")
    p.add_argument("--user-configs", action="store_true",
                   help="also scan this machine's Claude Desktop, Cursor, Windsurf, VS Code, Gemini and Zed MCP configs")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("--list-rules", action="store_true", help="print the rule catalogue and exit")
    p.add_argument("--version", action="version", version=f"mcp-warden {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    if args.list_rules:
        for r in RULES.values():
            print(f"{r.id}  {r.severity:<8}  {r.name:<26}  {r.summary}")
        return 0
    paths = args.paths or ([] if args.user_configs else ["."])
    missing = [p for p in paths if not Path(p).exists()]
    if missing:
        print(f"mcp-warden: path not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    result = scan(paths, excludes=args.exclude, include_user_configs=args.user_configs, min_severity=args.min_severity)
    if args.format == "text":
        force = bool(os.environ.get("FORCE_COLOR"))
        color = not args.no_color and not args.output and (force or (sys.stdout.isatty() and not os.environ.get("NO_COLOR")))
        report = render_text(result, color=color, fail_on=args.fail_on)
    else:
        report = RENDERERS[args.format](result)
    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"mcp-warden: {len(result.findings)} finding(s) written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(report)
    return 1 if failing(result, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
