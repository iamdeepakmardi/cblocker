#!/usr/bin/env bash
# cblocker emergency recovery script
# Restores system DNS settings and browser policies immediately

set -e

echo "==> [cblocker recovery] Restoring network DNS configuration..."

BACKUP_FILE="/var/lib/cblocker/resolv.conf.backup"
SYSTEM_RESOLV="/etc/resolv.conf"
DEFAULT_TARGET="../run/systemd/resolve/stub-resolv.conf"
ZEN_BACKUP="/var/lib/cblocker/zen_policy_backup.json"
ZEN_DIST_POLICY="/opt/zen-browser-bin/distribution/policies.json"
ZEN_ETC_POLICY="/etc/zen/policies/policies.json"
FIREFOX_ETC_POLICY="/etc/firefox/policies/policies.json"

# 1. Restore /etc/resolv.conf
if [ -f "$BACKUP_FILE" ]; then
    BACKUP_TYPE=$(cut -d: -f1 "$BACKUP_FILE")
    BACKUP_VAL=$(cut -d: -f2- "$BACKUP_FILE")

    if [ "$BACKUP_TYPE" = "symlink" ]; then
        echo "--> Restoring resolv.conf symlink to $BACKUP_VAL"
        rm -f "$SYSTEM_RESOLV"
        ln -sf "$BACKUP_VAL" "$SYSTEM_RESOLV"
    elif [ "$BACKUP_TYPE" = "content" ]; then
        echo "--> Restoring resolv.conf file content"
        rm -f "$SYSTEM_RESOLV"
        echo "$BACKUP_VAL" > "$SYSTEM_RESOLV"
    fi
    rm -f "$BACKUP_FILE"
else
    echo "--> Restoring standard systemd-resolved stub ($DEFAULT_TARGET)"
    rm -f "$SYSTEM_RESOLV"
    ln -sf "$DEFAULT_TARGET" "$SYSTEM_RESOLV"
fi

# 2. Revert systemd-resolved per-link DNS settings
echo "--> Reverting systemd-resolved interfaces..."
for link in $(resolvectl --json=short status 2>/dev/null | grep -o '"ifname":"[^"]*"' | cut -d'"' -f4); do
    resolvectl revert "$link" 2>/dev/null || true
done
resolvectl flush-caches 2>/dev/null || true

# 3. Restore browser policies
echo "--> Restoring browser policies (Zen / Firefox)..."
if [ -f "$ZEN_BACKUP" ]; then
    if [ -f "$ZEN_DIST_POLICY" ]; then
        cp "$ZEN_BACKUP" "$ZEN_DIST_POLICY"
    fi
    rm -f "$ZEN_BACKUP"
else
    # Default unblocked policy
    if [ -f "$ZEN_DIST_POLICY" ]; then
        cat << 'EOF' > "$ZEN_DIST_POLICY"
{
  "policies": {
    "DisableAppUpdate": true,
    "DefaultSerialGuardSetting": 3
  }
}
EOF
    fi
fi
rm -f "$ZEN_ETC_POLICY" "$FIREFOX_ETC_POLICY" 2>/dev/null || true

# 4. Update state.json if present
STATE_FILE="/var/lib/cblocker/state.json"
if [ -f "$STATE_FILE" ]; then
    python3 -c "
import json
try:
    with open('$STATE_FILE', 'r') as f:
        data = json.load(f)
    data['active'] = False
    with open('$STATE_FILE', 'w') as f:
        json.dump(data, f, indent=2)
except Exception:
    pass
" 2>/dev/null || true
fi

# 5. Restart systemd-resolved to ensure fresh state
systemctl restart systemd-resolved 2>/dev/null || true

echo "==> [cblocker recovery] Internet, DNS & Browser policies successfully restored!"
