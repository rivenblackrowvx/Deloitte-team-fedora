#!/usr/bin/env bash
# Arranca la IA local (Ollama, si está instalada), la API simulada del SOC (:8000) y nuestra API + UI (:8080).
#   OLLAMA_HOST=http://IP-del-portátil-con-GPU:11434 TARVIA_LLM_MODEL=qwen2.5:7b ./run.sh   → usar la GPU de otro equipo
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
DATA="${TARVIA_DATA:-$HERE/../DTT-UAB-The-Hack}"
PY="${PYTHON:-$HERE/../.venv/bin}"
OLLAMA_BIN="$(command -v ollama || echo "$HOME/.local/ollama/bin/ollama")"
if [ -z "$OLLAMA_HOST" ] && [ -x "$OLLAMA_BIN" ] && ! curl -s -m 1 http://127.0.0.1:11434/api/tags >/dev/null; then
  "$OLLAMA_BIN" serve >/tmp/tarvia-ollama.log 2>&1 &
  echo "IA local: Ollama arrancado (modelo ${TARVIA_LLM_MODEL:-qwen2.5:1.5b})"
fi
if ! curl -s -m 1 http://127.0.0.1:8000/containment/log >/dev/null; then
  ( cd "$DATA/06_herramientas" && "$PY/uvicorn" mock_soc_api:app --port 8000 --log-level warning ) &
  MOCK=$!
  trap 'kill $MOCK 2>/dev/null' EXIT
fi
echo "Abre http://localhost:8080  (modo demo: tecla d)"
cd "$HERE" && TARVIA_DATA="$DATA" "$PY/uvicorn" server.app:app --port 8080
