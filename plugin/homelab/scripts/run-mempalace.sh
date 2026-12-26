#!/bin/sh
set -eu
exec "${MEMPALACE_PYTHON:-$HOME/.mempalace/venv/bin/python}" -m mempalace.mcp_server
