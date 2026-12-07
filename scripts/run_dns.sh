#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

if [[ -f ".venv/bin/activate" ]]; then
  # shellcheck disable=SC1091
  source ".venv/bin/activate"
fi

if [[ -n "${INTEL_OPENVINO_DIR:-}" && -f "${INTEL_OPENVINO_DIR}/setupvars.sh" ]]; then
  # shellcheck disable=SC1091
  source "${INTEL_OPENVINO_DIR}/setupvars.sh" >/dev/null 2>&1 || true
fi

PY_BIN="python3"
if ! command -v "${PY_BIN}" >/dev/null 2>&1; then
  PY_BIN="python"
fi

echo "[PALANG.IN] Memulai Local AI-DNS Firewall (Port 53 memerlukan sudo/root; gunakan --port 5353 untuk uji non-root)."
exec "${PY_BIN}" -m src.dns_firewall.dns_server "$@"
