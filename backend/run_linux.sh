#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

API_HOST="${API_HOST:-0.0.0.0}"
API_PORT="${API_PORT:-5006}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
VENV_DIR="${VENV_DIR:-.venv_linux}"
REQ_FILE="requirements.txt"

log() { printf '[run_linux] %s\n' "$*"; }
warn() { printf '[run_linux] WARN: %s\n' "$*" >&2; }
fail() { printf '[run_linux] ERROR: %s\n' "$*" >&2; exit 1; }

install_backend_dependencies() {
    pip install --upgrade pip setuptools wheel || warn "pip/setuptools/wheel upgrade failed; continuing."

    if pip install -r "$REQ_FILE"; then
        return 0
    fi

    warn "Dependency install failed. Retrying without optional packet-capture dependency (scapy)."

    local tmp_req
    tmp_req="$(mktemp)"
    if ! grep -Evi '^\s*scapy([<>=!~].*)?\s*$' "$REQ_FILE" > "$tmp_req"; then
        rm -f "$tmp_req"
        return 1
    fi

    if pip install -r "$tmp_req"; then
        warn "Backend started without scapy. Packet capture will show unavailable until scapy is installed."
        rm -f "$tmp_req"
        return 0
    fi

    rm -f "$tmp_req"
    return 1
}

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    fail "Python not found: $PYTHON_BIN"
fi

if [[ ! -f "$REQ_FILE" ]]; then
    fail "Missing requirements file: $SCRIPT_DIR/$REQ_FILE"
fi

# Root-owned venvs can block package updates when run as a normal user.
if [[ -d "$VENV_DIR" && ! -w "$VENV_DIR" ]]; then
    warn "$VENV_DIR is not writable by $(id -un); using .venv_linux_user instead."
    VENV_DIR=".venv_linux_user"
fi

if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    log "Creating virtual environment: $VENV_DIR"
    "$PYTHON_BIN" -m venv "$VENV_DIR"
fi

source "$VENV_DIR/bin/activate"

REQ_HASH="$("$PYTHON_BIN" - <<'PY'
import hashlib
with open("requirements.txt", "rb") as fh:
    print(hashlib.sha256(fh.read()).hexdigest())
PY
)"
REQ_STAMP="$VENV_DIR/.requirements.sha256"
CURRENT_HASH=""
if [[ -f "$REQ_STAMP" ]]; then
    CURRENT_HASH="$(cat "$REQ_STAMP" 2>/dev/null || true)"
fi

if [[ "$REQ_HASH" != "$CURRENT_HASH" ]]; then
    log "Installing/updating backend dependencies..."
    if ! install_backend_dependencies; then
        fail "Unable to install backend dependencies from $REQ_FILE"
    fi
    printf '%s\n' "$REQ_HASH" > "$REQ_STAMP"
else
    log "Dependencies are up to date."
fi

if [[ "$EUID" -ne 0 ]]; then
    warn "Running without root privileges: event log / privileged network visibility may be limited."
    warn "For full forensic visibility run: sudo ./run_linux.sh"
else
    log "Running with root privileges."
fi

log "Starting backend on http://$API_HOST:$API_PORT"
exec "$PYTHON_BIN" main.py
