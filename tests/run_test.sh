#!/usr/bin/env bash
# Offline test: synthetic tenant -> MCP parse -> MCP-only build -> full build with collector + history -> assertions.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
WORK="${1:-$(mktemp -d)}"
python3 "$HERE/make_fixture.py" "$WORK"
python3 "$ROOT/scripts/parse_mcp_outputs.py" --assets "$WORK/assets" --acr-min 8 --counts "$WORK/counts.txt" \
        --outputs "$WORK/outputs" --out "$WORK/mcp_data.json"
python3 "$ROOT/scripts/build_dashboard.py" --mcp "$WORK/mcp_data.json" --lang en --out "$WORK/dashboard_mcp.html"
python3 "$ROOT/scripts/build_dashboard.py" --mcp "$WORK/mcp_data.json" --collector "$WORK/info_findings.json" \
        --history "$WORK/run_history.json" --history-out "$WORK/run_history_out.json" --lang pt --out "$WORK/dashboard.html"
python3 "$HERE/check.py" "$WORK"
echo "outputs in $WORK"
