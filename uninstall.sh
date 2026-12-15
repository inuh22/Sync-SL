#!/usr/bin/env bash

set -euo pipefail

APP_NAME="sync-sl"
INSTALL_DIR="/opt/$APP_NAME"
CONFIG_DIR="/etc/$APP_NAME"
BIN_PATH="/usr/local/bin/$APP_NAME"
SYSTEMD_DIR="/etc/systemd/system"
SERVICE_FILE="$SYSTEMD_DIR/$APP_NAME.service"
TIMER_FILE="$SYSTEMD_DIR/$APP_NAME.timer"

ASSUME_YES=false
PURGE_CONFIG=false

usage() {
    cat <<'EOF'
Usage: sudo ./uninstall.sh [OPTIONS]

Remove Sync_SL (/opt/sync-sl, /usr/local/bin/sync-sl, and systemd units if installed).
Preserves /etc/sync-sl by default unless --purge is passed.

Options:
  -y, --yes     Skip interactive confirmation prompt
  --purge       Also remove /etc/sync-sl configuration directory
  -h, --help    Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -y|--yes)
            ASSUME_YES=true
            shift
            ;;
        --purge)
            PURGE_CONFIG=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[X] Unknown option: $1"
            usage
            exit 1
            ;;
    esac
done

echo "[/] Uninstalling Sync_SL..."

# Require root
if [[ "$EUID" -ne 0 ]]; then
    echo "[X] Please run: sudo ./uninstall.sh"
    exit 1
fi

echo ""
echo "The following will be removed:"
echo "  - $INSTALL_DIR"
echo "  - $BIN_PATH"
if [[ -f "$SERVICE_FILE" || -f "$TIMER_FILE" ]]; then
    echo "  - $SERVICE_FILE"
    echo "  - $TIMER_FILE"
fi
if [[ "$PURGE_CONFIG" == true ]]; then
    echo "  - $CONFIG_DIR (--purge)"
else
    echo ""
    echo "The following will be preserved:"
    echo "  - $CONFIG_DIR"
fi
echo ""

if [[ "$ASSUME_YES" != true ]]; then
    read -rp "Continue uninstalling? [y/N]: " answer
    if [[ ! "$answer" =~ ^[Yy]$ ]]; then
        echo "[!] Uninstallation cancelled."
        exit 0
    fi
fi

# Stop, disable, and remove systemd units if present
if [[ -f "$TIMER_FILE" || -f "$SERVICE_FILE" ]]; then
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemctl disable --now sync-sl.timer >/dev/null 2>&1 || true
        systemctl stop sync-sl.service >/dev/null 2>&1 || true
    fi
    rm -f -- "$TIMER_FILE" "$SERVICE_FILE"
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemctl daemon-reload
    fi
    echo "[+] Systemd units removed"
fi

# Remove application
if [[ -d "$INSTALL_DIR" ]]; then
    rm -rf -- "$INSTALL_DIR"
    echo "[+] Application removed"
fi

# Remove launcher (regular file or symlink, including dangling symlinks)
if [[ -L "$BIN_PATH" || -f "$BIN_PATH" ]]; then
    rm -f -- "$BIN_PATH"
    echo "[+] Launcher removed"
fi

# Optionally purge configuration directory
if [[ "$PURGE_CONFIG" == true && -d "$CONFIG_DIR" ]]; then
    rm -rf -- "$CONFIG_DIR"
    echo "[+] Configuration purged: $CONFIG_DIR"
fi

echo ""
echo "[+] Sync_SL uninstalled successfully!"
if [[ "$PURGE_CONFIG" != true ]]; then
    echo "[+] Configuration preserved at: $CONFIG_DIR"
fi
