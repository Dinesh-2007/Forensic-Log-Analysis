#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$SCRIPT_DIR/backend"
FRONTEND_DIR="$SCRIPT_DIR/frontend"
LOG_DIR="$SCRIPT_DIR/.logs"
BACKEND_PID_FILE="$SCRIPT_DIR/.backend.pid"
FRONTEND_PID_FILE="$SCRIPT_DIR/.frontend.pid"
VECTOR_PID_FILE="$SCRIPT_DIR/.vector.pid"

BACKEND_PORT="${BACKEND_PORT:-5006}"
FRONTEND_PORT="${FRONTEND_PORT:-3000}"
VECTOR_ENABLED="${ENABLE_VECTOR_AGENT:-0}"
VECTOR_CONFIG_PATH="${VECTOR_CONFIG_PATH:-$BACKEND_DIR/vector/vector.toml}"
ACTION="${1:-start}"

mkdir -p "$LOG_DIR"

log() { printf '[stack] %s\n' "$*"; }
warn() { printf '[stack] WARN: %s\n' "$*" >&2; }
fail() { printf '[stack] ERROR: %s\n' "$*" >&2; exit 1; }

is_pid_running() {
    local pid="$1"
    [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null
}

read_pid() {
    local file="$1"
    [[ -f "$file" ]] && tr -d '[:space:]' < "$file" || true
}

detect_backend_pid() {
    if ! command -v pgrep >/dev/null 2>&1; then
        listener_pids_on_port "$BACKEND_PORT" | head -n 1
        return 0
    fi
    local pid cwd
    for pid in $(pgrep -f "python.*main.py" 2>/dev/null || true); do
        cwd="$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)"
        if [[ "$cwd" == "$BACKEND_DIR" ]]; then
            echo "$pid"
            return 0
        fi
    done
    listener_pids_on_port "$BACKEND_PORT" | head -n 1
}

detect_frontend_pid() {
    if ! command -v pgrep >/dev/null 2>&1; then
        listener_pids_on_port "$FRONTEND_PORT" | head -n 1
        return 0
    fi
    local pid cwd
    for pid in $(pgrep -f "node .*vite/bin/vite.js" 2>/dev/null || true); do
        cwd="$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)"
        if [[ "$cwd" == "$FRONTEND_DIR" ]]; then
            echo "$pid"
            return 0
        fi
    done
    listener_pids_on_port "$FRONTEND_PORT" | head -n 1
}

kill_pid_file() {
    local file="$1"
    local name="$2"
    local pid
    pid="$(read_pid "$file")"
    if [[ -z "$pid" ]]; then
        return 0
    fi
    if is_pid_running "$pid"; then
        log "Stopping $name (PID $pid)"
        kill "$pid" 2>/dev/null || true
        for _ in {1..20}; do
            if ! is_pid_running "$pid"; then
                break
            fi
            sleep 0.2
        done
        if is_pid_running "$pid"; then
            warn "$name did not stop gracefully; sending SIGKILL"
            kill -9 "$pid" 2>/dev/null || true
        fi
    fi
    rm -f "$file"
}

kill_matching_processes() {
    local name="$1"
    local pattern="$2"
    if ! command -v pgrep >/dev/null 2>&1; then
        return 0
    fi
    local pids
    pids="$(pgrep -f "$pattern" 2>/dev/null || true)"
    if [[ -z "$pids" ]]; then
        return 0
    fi
    local pid
    for pid in $pids; do
        if [[ "$pid" == "$$" ]]; then
            continue
        fi
        log "Stopping $name leftover PID $pid"
        kill "$pid" 2>/dev/null || true
    done
}

listener_pids_on_port() {
    local port="$1"
    local pids=""

    if command -v lsof >/dev/null 2>&1; then
        pids="$(lsof -ti "TCP:${port}" -sTCP:LISTEN 2>/dev/null || true)"
    fi
    if [[ -z "$pids" ]] && command -v ss >/dev/null 2>&1; then
        pids="$(ss -ltnp "sport = :${port}" 2>/dev/null | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p' || true)"
    fi
    if [[ -z "$pids" ]] && command -v fuser >/dev/null 2>&1; then
        pids="$(fuser -n tcp "$port" 2>/dev/null || true)"
    fi

    printf '%s\n' "$pids" | tr ' ' '\n' | sed -n '/^[0-9][0-9]*$/p' | sort -u
}

kill_listeners_on_port() {
    local port="$1"
    local pids
    pids="$(listener_pids_on_port "$port" | tr '\n' ' ' | xargs)"
    if [[ -n "$pids" ]]; then
        warn "Port $port is already in use. Stopping listener(s): $pids"
        kill $pids 2>/dev/null || true
        sleep 0.5
        local survivors=""
        local pid
        for pid in $pids; do
            if is_pid_running "$pid"; then
                survivors="$survivors $pid"
            fi
        done
        survivors="$(echo "$survivors" | xargs || true)"
        if [[ -n "$survivors" ]]; then
            warn "Port $port listener(s) still active, sending SIGKILL: $survivors"
            kill -9 $survivors 2>/dev/null || true
        fi
    fi
}

node_runtime_cmd() {
    if command -v npm >/dev/null 2>&1; then
        echo "npm run dev -- --host 0.0.0.0 --port $FRONTEND_PORT"
        return 0
    fi

    if command -v node >/dev/null 2>&1; then
        echo "node ./node_modules/vite/bin/vite.js --host 0.0.0.0 --port $FRONTEND_PORT"
        return 0
    fi

    local candidates=(
        "$HOME/.lmstudio/.internal/utils/node"
        "$HOME/.cache/ms-playwright-go/1.50.1/node"
        "$HOME/.cache/ms-playwright-go/1.51.0/node"
        "$HOME/.cache/ms-playwright-go/1.52.0/node"
    )

    local node_bin
    for node_bin in "${candidates[@]}"; do
        if [[ -x "$node_bin" ]]; then
            echo "\"$node_bin\" ./node_modules/vite/bin/vite.js --host 0.0.0.0 --port $FRONTEND_PORT"
            return 0
        fi
    done

    return 1
}

start_backend() {
    [[ -d "$BACKEND_DIR" ]] || fail "Backend directory not found: $BACKEND_DIR"
    [[ -x "$BACKEND_DIR/run_linux.sh" ]] || chmod +x "$BACKEND_DIR/run_linux.sh"

    local backend_cmd="cd \"$BACKEND_DIR\" && ./run_linux.sh"
    if command -v setsid >/dev/null 2>&1; then
        nohup setsid bash -lc "$backend_cmd" > "$LOG_DIR/backend.log" 2>&1 &
    else
        nohup bash -lc "$backend_cmd" > "$LOG_DIR/backend.log" 2>&1 &
    fi
    local pid=$!
    echo "$pid" > "$BACKEND_PID_FILE"
    log "Backend started (PID $pid)"
}

start_frontend() {
    [[ -d "$FRONTEND_DIR" ]] || fail "Frontend directory not found: $FRONTEND_DIR"
    [[ -f "$FRONTEND_DIR/package.json" ]] || fail "Missing frontend/package.json"

    local frontend_cmd
    frontend_cmd="$(node_runtime_cmd)" || fail "Node/npm runtime not found. Install Node.js 18+."

    local cmd="cd \"$FRONTEND_DIR\" && $frontend_cmd"
    if [[ -n "${SUDO_USER:-}" && "$EUID" -eq 0 ]]; then
        if command -v setsid >/dev/null 2>&1; then
            nohup setsid sudo -u "$SUDO_USER" bash -lc "$cmd" > "$LOG_DIR/frontend.log" 2>&1 &
        else
            nohup sudo -u "$SUDO_USER" bash -lc "$cmd" > "$LOG_DIR/frontend.log" 2>&1 &
        fi
    else
        if command -v setsid >/dev/null 2>&1; then
            nohup setsid bash -lc "$cmd" > "$LOG_DIR/frontend.log" 2>&1 &
        else
            nohup bash -lc "$cmd" > "$LOG_DIR/frontend.log" 2>&1 &
        fi
    fi
    local pid=$!
    echo "$pid" > "$FRONTEND_PID_FILE"
    log "Frontend started (PID $pid)"
}

start_vector() {
    if [[ "$VECTOR_ENABLED" != "1" ]]; then
        return 0
    fi
    if ! command -v vector >/dev/null 2>&1; then
        warn "ENABLE_VECTOR_AGENT=1 but 'vector' binary not found; skipping vector startup."
        return 0
    fi

    if [[ ! -f "$VECTOR_CONFIG_PATH" ]]; then
        local example_path="$BACKEND_DIR/vector/vector.toml.example"
        if [[ -f "$example_path" ]]; then
            cp "$example_path" "$VECTOR_CONFIG_PATH"
            log "Created Vector config from example: $VECTOR_CONFIG_PATH"
        else
            warn "Vector config missing: $VECTOR_CONFIG_PATH"
            return 0
        fi
    fi

    local vector_cmd="cd \"$SCRIPT_DIR\" && VECTOR_BACKEND_URI=\"http://127.0.0.1:$BACKEND_PORT/api/ingest/vector/events\" vector --config \"$VECTOR_CONFIG_PATH\""
    if [[ -n "${SUDO_USER:-}" && "$EUID" -eq 0 ]]; then
        if command -v setsid >/dev/null 2>&1; then
            nohup setsid sudo -u "$SUDO_USER" bash -lc "$vector_cmd" > "$LOG_DIR/vector.log" 2>&1 &
        else
            nohup sudo -u "$SUDO_USER" bash -lc "$vector_cmd" > "$LOG_DIR/vector.log" 2>&1 &
        fi
    else
        if command -v setsid >/dev/null 2>&1; then
            nohup setsid bash -lc "$vector_cmd" > "$LOG_DIR/vector.log" 2>&1 &
        else
            nohup bash -lc "$vector_cmd" > "$LOG_DIR/vector.log" 2>&1 &
        fi
    fi
    local pid=$!
    echo "$pid" > "$VECTOR_PID_FILE"
    log "Vector agent started (PID $pid)"
}

wait_for_http() {
    local url="$1"
    local name="$2"
    local attempts="${3:-30}"
    if ! command -v curl >/dev/null 2>&1; then
        warn "curl not found; skipping $name readiness check"
        return 0
    fi
    for _ in $(seq 1 "$attempts"); do
        if curl -fsS "$url" >/dev/null 2>&1; then
            log "$name is ready: $url"
            return 0
        fi
        sleep 1
    done
    warn "$name did not become ready in time: $url"
    return 1
}

print_status() {
    local bpid fpid
    bpid="$(detect_backend_pid)"
    fpid="$(detect_frontend_pid)"
    local vpid
    vpid="$(read_pid "$VECTOR_PID_FILE")"
    if [[ -n "$bpid" ]]; then
        echo "$bpid" > "$BACKEND_PID_FILE"
    else
        rm -f "$BACKEND_PID_FILE"
    fi
    if [[ -n "$fpid" ]]; then
        echo "$fpid" > "$FRONTEND_PID_FILE"
    else
        rm -f "$FRONTEND_PID_FILE"
    fi
    if [[ -n "$vpid" ]] && ! is_pid_running "$vpid"; then
        rm -f "$VECTOR_PID_FILE"
        vpid=""
    fi
    log "Backend PID: ${bpid:-not running}"
    log "Frontend PID: ${fpid:-not running}"
    if [[ "$VECTOR_ENABLED" == "1" ]]; then
        log "Vector PID: ${vpid:-not running}"
    fi
    if command -v curl >/dev/null 2>&1; then
        curl -fsS "http://localhost:$BACKEND_PORT/health" >/dev/null 2>&1 \
            && log "Backend health: OK (http://localhost:$BACKEND_PORT/health)" \
            || warn "Backend health: unavailable"
        curl -fsS "http://localhost:$FRONTEND_PORT" >/dev/null 2>&1 \
            && log "Frontend: reachable (http://localhost:$FRONTEND_PORT)" \
            || warn "Frontend: unavailable"
        if [[ "$VECTOR_ENABLED" == "1" ]]; then
            curl -fsS "http://localhost:$BACKEND_PORT/api/ingest/vector/status" >/dev/null 2>&1 \
                && log "Vector ingest endpoint: reachable" \
                || warn "Vector ingest endpoint: unavailable"
        fi
    fi
}

stop_stack() {
    kill_pid_file "$BACKEND_PID_FILE" "backend"
    kill_pid_file "$FRONTEND_PID_FILE" "frontend"
    kill_pid_file "$VECTOR_PID_FILE" "vector"
    kill_matching_processes "backend" "$BACKEND_DIR/main.py"
    kill_matching_processes "frontend" "$FRONTEND_DIR/node_modules/.bin/../vite/bin/vite.js"
    kill_matching_processes "frontend" "npm run dev -- --host 0.0.0.0 --port $FRONTEND_PORT"
    kill_listeners_on_port "$BACKEND_PORT"
    kill_listeners_on_port "$FRONTEND_PORT"
}

start_stack() {
    if [[ "$EUID" -ne 0 ]]; then
        warn "Not running as root: privileged forensic collection may be limited."
        warn "For full visibility use: sudo ./start_stack.sh"
    fi

    stop_stack
    kill_listeners_on_port "$BACKEND_PORT"
    kill_listeners_on_port "$FRONTEND_PORT"

    start_backend
    start_frontend
    start_vector

    wait_for_http "http://localhost:$BACKEND_PORT/health" "Backend" 40 || true
    wait_for_http "http://localhost:$FRONTEND_PORT" "Frontend" 40 || true
    print_status
}

case "$ACTION" in
    start)
        start_stack
        ;;
    stop)
        stop_stack
        ;;
    restart)
        stop_stack
        start_stack
        ;;
    status)
        print_status
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status}"
        exit 1
        ;;
esac
