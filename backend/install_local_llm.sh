#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

OFFLINE_PROVIDER="${OFFLINE_PROVIDER:-llama_cpp}"
OFFLINE_MODEL="${OFFLINE_MODEL:-tracematrix-local:latest}"
OLLAMA_BASE_URL="${OLLAMA_BASE_URL:-http://127.0.0.1:11434}"
LOCAL_LLM_MODEL_PATH="${LOCAL_LLM_MODEL_PATH:-/home/mittai/Documents/VS/model test/tracematrix-model/tracematrix-llama3.2-3b-f16.gguf}"

if [[ "${OFFLINE_PROVIDER}" == "llama_cpp" || "${OFFLINE_PROVIDER}" == "llama-cpp" || "${OFFLINE_PROVIDER}" == "gguf" ]]; then
    echo "[install_local_llm] Using direct GGUF model via llama-cpp-python."
    if [[ ! -f "${LOCAL_LLM_MODEL_PATH}" ]]; then
        echo "[install_local_llm] ERROR: GGUF model file not found at:"
        echo "  ${LOCAL_LLM_MODEL_PATH}"
        echo "[install_local_llm] Set LOCAL_LLM_MODEL_PATH to a valid .gguf path and retry."
        exit 1
    fi
    echo "[install_local_llm] GGUF model detected:"
    echo "  ${LOCAL_LLM_MODEL_PATH}"
    echo "[install_local_llm] Recommended backend .env values:"
    echo "  OFFLINE_PROVIDER=llama_cpp"
    echo "  LOCAL_LLM_MODEL_PATH=${LOCAL_LLM_MODEL_PATH}"
    echo "  LLM_PROVIDER=hybrid"
    echo "Run backend and check: GET /api/llm/status"
    exit 0
fi

if ! command -v ollama >/dev/null 2>&1; then
    echo "[install_local_llm] ERROR: 'ollama' command not found."
    echo "[install_local_llm] Install Ollama first: https://ollama.com/download"
    exit 1
fi

echo "[install_local_llm] Checking Ollama daemon..."
if ! curl -fsS "${OLLAMA_BASE_URL}/api/tags" >/dev/null 2>&1; then
    echo "[install_local_llm] Ollama API not reachable at ${OLLAMA_BASE_URL}."
    echo "[install_local_llm] Try: ollama serve"
    exit 1
fi

echo "[install_local_llm] Pulling offline model: ${OFFLINE_MODEL}"
ollama pull "${OFFLINE_MODEL}"

echo "[install_local_llm] Installed offline model successfully."
echo "[install_local_llm] Recommended backend .env values:"
echo "  OFFLINE_PROVIDER=ollama"
echo "  OFFLINE_MODEL=${OFFLINE_MODEL}"
echo "  OLLAMA_BASE_URL=${OLLAMA_BASE_URL}"
echo "Run backend and check: GET /api/llm/status"
