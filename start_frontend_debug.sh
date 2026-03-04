#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/frontend"

CMD=""
if command -v npm >/dev/null 2>&1; then
    CMD="npm run dev -- --host 0.0.0.0 --port 3000"
elif command -v node >/dev/null 2>&1; then
    CMD="node ./node_modules/vite/bin/vite.js --host 0.0.0.0 --port 3000"
elif [[ -x "$HOME/.lmstudio/.internal/utils/node" ]]; then
    CMD="\"$HOME/.lmstudio/.internal/utils/node\" ./node_modules/vite/bin/vite.js --host 0.0.0.0 --port 3000"
else
    echo "ERROR: Node/npm runtime not found."
    exit 1
fi

nohup bash -lc "$CMD" > frontend_startup.log 2>&1 &
echo $! > frontend_pid.txt
echo "Frontend started with PID $(cat frontend_pid.txt)"
