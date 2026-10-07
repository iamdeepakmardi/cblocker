#!/usr/bin/env bash
# cblocker - Uninstaller Script for Omarchy Linux

set -euo pipefail

if [ "$EUID" -ne 0 ]; then
    echo "==> Error: Please run uninstall.sh with sudo:"
    echo "    sudo ./uninstall.sh"
    exit 1
fi

INSTALL_DIR="/opt/cblocker"
BIN_LINK="/usr/local/bin/cblocker"
SERVICE_FILE="/etc/systemd/system/cblocker.service"

echo "==> Restoring system DNS before uninstalling..."
if [ -f "$INSTALL_DIR/recovery.sh" ]; then
    bash "$INSTALL_DIR/recovery.sh" || true
elif [ -f "./recovery.sh" ]; then
    bash "./recovery.sh" || true
fi

echo "==> Stopping and disabling cblocker.service..."
systemctl stop cblocker.service 2>/dev/null || true
systemctl disable cblocker.service 2>/dev/null || true

echo "==> Removing system files..."
rm -f "$SERVICE_FILE"
systemctl daemon-reload

rm -f "$BIN_LINK"
rm -rf "$INSTALL_DIR"
rm -rf "/var/lib/cblocker"
rm -rf "/run/cblocker"

echo "==> CBlocker uninstalled successfully. Internet DNS is back to normal."
