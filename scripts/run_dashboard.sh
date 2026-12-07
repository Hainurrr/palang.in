#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

if [[ -f ".venv/bin/activate" ]]; then
  # shellcheck disable=SC1091
  source ".venv/bin/activate"
fi

PY_BIN="python3"
if ! command -v "${PY_BIN}" >/dev/null 2>&1; then
  PY_BIN="python"
fi

PORT="${STREAMLIT_PORT:-8501}"
echo "[PALANG.IN] Membuka Admin Dashboard pada http://localhost:${PORT}"
exec "${PY_BIN}" -m streamlit run src/dashboard/app.py --server.port "${PORT}" "$@"
