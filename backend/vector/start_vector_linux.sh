#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
CONFIG_PATH="${1:-$SCRIPT_DIR/vector.toml}"
BACKEND_URI="${VECTOR_BACKEND_URI:-http://127.0.0.1:5006/api/ingest/vector/events}"

log() { printf '[vector] %s\n' "$*"; }
fail() { printf '[vector] ERROR: %s\n' "$*" >&2; exit 1; }

if ! command -v vector >/dev/null 2>&1; then
    fail "'vector' binary not found. Install Vector.dev first: https://vector.dev/docs/setup/installation/"
fi

if [[ ! -f "$CONFIG_PATH" ]]; then
    if [[ -f "$SCRIPT_DIR/vector.toml.example" ]]; then
        cp "$SCRIPT_DIR/vector.toml.example" "$CONFIG_PATH"
        log "Created config: $CONFIG_PATH"
    else
        fail "Missing config and template: $CONFIG_PATH"
    fi
fi

cd "$ROOT_DIR"
mkdir -p "$SCRIPT_DIR/archive" "$SCRIPT_DIR/.vector-data"
export VECTOR_BACKEND_URI="$BACKEND_URI"
log "Starting Vector with config: $CONFIG_PATH"
log "Backend ingest endpoint: $VECTOR_BACKEND_URI"
exec vector --config "$CONFIG_PATH"
