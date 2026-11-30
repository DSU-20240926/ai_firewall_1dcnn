#!/usr/bin/env bash
set -euo pipefail

# Install or uninstall 24/7 systemd service (`ai-firewall.service`)
# Launches BOTH the 1D-CNN Hybrid IPS Firewall AND Embedded SOC Web Dashboard (127.0.0.1:8000) in ONE process.
#
# Usage:
#   Install & start: sudo bash scripts/install_systemd.sh
#   Uninstall:       sudo bash scripts/install_systemd.sh --uninstall

SERVICE_NAME="ai-firewall"
UNIT_PATH="/etc/systemd/system/${SERVICE_NAME}.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PYTHON_BIN="${APP_DIR}/.venv/bin/python"
CFG_PATH="${APP_DIR}/ips_config.json"

if [[ "${EUID}" -ne 0 ]]; then
  echo "[Error] Please run with sudo: sudo bash scripts/install_systemd.sh"
  exit 1
fi

if [[ "${1:-}" == "--uninstall" ]]; then
  echo "[Uninstall] Stopping and disabling ${SERVICE_NAME}.service ..."
  systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
  systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
  rm -f "${UNIT_PATH}"
  systemctl daemon-reload
  echo "[OK] Removed ${SERVICE_NAME}.service"
  exit 0
fi

if [[ ! -x "${PYTHON_BIN}" ]]; then
  echo "[Error] Virtualenv Python not found at ${PYTHON_BIN}"
  exit 1
fi

if [[ ! -f "${CFG_PATH}" ]]; then
  cp "${APP_DIR}/ips_config.example.json" "${CFG_PATH}"
  if [[ -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
    chown "${SUDO_UID}:${SUDO_GID}" "${CFG_PATH}"
  fi
  echo "[Init] Created ${CFG_PATH} from ips_config.example.json."
  echo "       IMPORTANT: Edit ${CFG_PATH} and put your home/admin IP in \"whitelist\"!"
fi

# Safety check: warn if whitelist is empty before starting 24/7 service
if grep -qE '"whitelist"\s*:\s*\[\s*\]' "${CFG_PATH}"; then
  echo "=============================================================================="
  echo "[WARN] \"whitelist\" in ${CFG_PATH} is currently empty []!"
  echo "       Active SSH IPs are auto-detected at start, BUT on a future server reboot"
  echo "       without an active SSH session, your home IP will NOT be auto-detected."
  echo "       Recommended: add your home IP (e.g. \"whitelist\": [\"1.2.3.4\"]) then restart."
  echo "=============================================================================="
fi

cat > "${UNIT_PATH}" << EOF
[Unit]
Description=1D-CNN Hybrid AI IPS Firewall + Embedded SOC Web Dashboard
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
ExecStart=${PYTHON_BIN} ${APP_DIR}/src/daemon.py --config ${CFG_PATH} --with-dashboard
Restart=on-failure
RestartSec=5
KillSignal=SIGINT
TimeoutStopSec=15
Nice=5
MemoryMax=450M
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}"
systemctl restart "${SERVICE_NAME}"

echo ""
echo "[OK] ${SERVICE_NAME}.service is installed, enabled on boot, and running!"
echo "     Firewall + SOC Dashboard (http://127.0.0.1:8000) are running together."
echo ""
echo "Useful commands:"
echo "  Status : sudo systemctl status ${SERVICE_NAME}"
echo "  Logs   : sudo journalctl -u ${SERVICE_NAME} -f"
echo "  Restart: sudo systemctl restart ${SERVICE_NAME}"
echo "  Stop   : sudo systemctl stop ${SERVICE_NAME}"
echo "  Remove : sudo bash scripts/install_systemd.sh --uninstall"
echo "  Report : .venv/bin/python scripts/analyze_logs.py"
