#!/usr/bin/env bash
# cblocker - Installation Script for Omarchy Linux

set -euo pipefail

if [ "$EUID" -ne 0 ]; then
    echo "==> Error: Please run install.sh with sudo:"
    echo "    sudo ./install.sh"
    exit 1
fi

INSTALL_DIR="/opt/cblocker"
BIN_LINK="/usr/local/bin/cblocker"
SERVICE_FILE="/etc/systemd/system/cblocker.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> Installing CBlocker to $INSTALL_DIR..."
mkdir -p "$INSTALL_DIR"
mkdir -p "/var/lib/cblocker"
mkdir -p "/run/cblocker"

# Copy python files
cp "$SCRIPT_DIR/cblocker" "$INSTALL_DIR/"
cp "$SCRIPT_DIR/daemon.py" "$INSTALL_DIR/"
cp "$SCRIPT_DIR/tui.py" "$INSTALL_DIR/"
cp "$SCRIPT_DIR/client.py" "$INSTALL_DIR/"
cp "$SCRIPT_DIR/recovery.sh" "$INSTALL_DIR/"
chmod +x "$INSTALL_DIR/cblocker" "$INSTALL_DIR/recovery.sh"
chown -R root:wheel "$INSTALL_DIR"
chmod -R g+rwX "$INSTALL_DIR"

# Create symlink in /usr/local/bin
echo "==> Creating binary symlink: $BIN_LINK -> $INSTALL_DIR/cblocker"
ln -sf "$INSTALL_DIR/cblocker" "$BIN_LINK"

# Install systemd service
echo "==> Installing systemd service: $SERVICE_FILE"
cp "$SCRIPT_DIR/cblocker.service" "$SERVICE_FILE"

# Reload and enable systemd service
echo "==> Enabling and starting cblocker.service..."
systemctl daemon-reload
systemctl enable cblocker.service
systemctl restart cblocker.service

# Sleep a moment for socket creation
sleep 1

# Check status
if systemctl is-active --quiet cblocker.service; then
    echo "=========================================================="
    echo "  ✓ CBlocker installed and daemon is running successfully!"
    echo "=========================================================="
    echo ""
    echo "You can now launch the dashboard anytime (no sudo needed):"
    echo "    cblocker"
    echo ""
    echo "Or use CLI commands:"
    echo "    cblocker status"
    echo "    cblocker start 20"
    echo "    cblocker stop"
    echo "    cblocker add <domain>"
    echo "    cblocker remove <domain>"
    echo "    cblocker restore"
    echo ""
    echo "Emergency recovery script located at:"
    echo "    sudo /opt/cblocker/recovery.sh"
    echo "=========================================================="
else
    echo "==> Warning: cblocker.service did not start cleanly. Check logs with:"
    echo "    journalctl -u cblocker.service -e"
fi
