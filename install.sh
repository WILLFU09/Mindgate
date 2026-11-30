#!/usr/bin/env sh
set -eu
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
UV_PY="${XDG_DATA_HOME:-$HOME/.local/share}/uv/tools/serena-agent/bin/python"
if [ -x "$UV_PY" ]; then
    exec "$UV_PY" -X utf8 "$SCRIPT_DIR/install.py" "$@"
fi
MAC_UV_PY="$HOME/Library/Application Support/uv/tools/serena-agent/bin/python"
if [ -x "$MAC_UV_PY" ]; then
    exec "$MAC_UV_PY" -X utf8 "$SCRIPT_DIR/install.py" "$@"
fi
exec python3 -X utf8 "$SCRIPT_DIR/install.py" "$@"
