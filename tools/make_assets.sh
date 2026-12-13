#!/usr/bin/env bash
# Regenerate assets/demo.svg from a real run of the CLI against the bundled fixtures.
set -euo pipefail
cd "$(dirname "$0")/.."
FORCE_COLOR=1 PYTHONPATH=src python3 -m mcpwarden examples/vulnerable --fail-on high \
  | python3 tools/ansi2svg.py --title "mcp-warden — examples/vulnerable" --prompt "mcp-warden examples/vulnerable" --max-lines 34 > assets/demo.svg || true
echo "assets/demo.svg regenerated"
