#!/usr/bin/env bash
# MCP server over this Egregore instance (see egregore_runtime/mcp_server.py).
#   bash bin/mcp.sh stdio [--member LOGIN] [--no-push]
#   EGREGORE_MCP_GATEWAY_TOKEN=... bash bin/mcp.sh http [--host 127.0.0.1] [--port 8765]
#   bash bin/mcp.sh members add|remove|list ...
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export EGREGORE_ROOT="$ROOT"
export EGREGORE_RUNTIME="${EGREGORE_RUNTIME:-mcp}"
export PYTHONSAFEPATH=1 PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"

exec python3 -m egregore_runtime.mcp_server "$@"
