#!/usr/bin/env bash
set -euo pipefail

# One-command foreground launcher: starts BOTH the 1D-CNN Hybrid IPS firewall AND SOC Web Dashboard.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PYTHON_BIN="${APP_DIR}/.venv/bin/python"
CFG_PATH="${APP_DIR}/ips_config.json"

if [[ "${EUID}" -ne 0 ]]; then
  echo "[Error] Run with sudo: sudo bash scripts/start_vps.sh"
  exit 1
fi

if [[ ! -x "${PYTHON_BIN}" ]]; then
  echo "[Error] Virtualenv not found at ${PYTHON_BIN}. Run python3 -m venv .venv && .venv/bin/pip install -r requirements-vps.txt"
  exit 1
fi

if [[ ! -f "${CFG_PATH}" ]]; then
  cp "${APP_DIR}/ips_config.example.json" "${CFG_PATH}"
  echo "[Init] Created ${CFG_PATH} from template. Add your admin/home IP to \"whitelist\"!"
fi

exec "${PYTHON_BIN}" "${APP_DIR}/src/daemon.py" --config "${CFG_PATH}" --with-dashboard "$@"
