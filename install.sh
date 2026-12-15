#!/usr/bin/env bash

set -euo pipefail

APP_NAME="sync-sl"
INSTALL_DIR="/opt/$APP_NAME"
CONFIG_DIR="/etc/$APP_NAME"
BIN_PATH="/usr/local/bin/$APP_NAME"

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[/] Installing Sync_SL..."

# Require root
if [[ "$EUID" -ne 0 ]]; then
    echo "[X] Please run: sudo ./install.sh"
    exit 1
fi

# Check required files
for file in pyproject.toml config.ini.example src/sync_sl/app.py; do
    if [[ ! -f "$SOURCE_DIR/$file" ]]; then
        echo "[X] Missing required file: $file"
        exit 1
    fi
done

# Install application directory
mkdir -p "$INSTALL_DIR"

# Install configuration directory
mkdir -p "$CONFIG_DIR"

# Preserve existing configuration
if [[ ! -f "$CONFIG_DIR/config.ini" ]]; then
    install -m 600 "$SOURCE_DIR/config.ini.example" "$CONFIG_DIR/config.ini"
    echo "[+] Configuration installed"
else
    echo "[!] Existing configuration preserved"
fi

# Create Python virtual environment
if [[ ! -x "$INSTALL_DIR/.venv/bin/python" ]]; then
    echo "[/] Creating Python virtual environment..."
    python3 -m venv "$INSTALL_DIR/.venv"
fi

# Install package and dependencies
echo "[/] Installing Sync_SL package..."

"$INSTALL_DIR/.venv/bin/python" -m pip install "$SOURCE_DIR"

# Link executable launcher from the virtual environment
echo "[/] Creating command..."

ln -sf "$INSTALL_DIR/.venv/bin/$APP_NAME" "$BIN_PATH"
chmod 755 "$INSTALL_DIR"

echo ""
echo "[+] Sync_SL installed successfully!"
echo "[+] Application: $INSTALL_DIR"
echo "[+] Configuration: $CONFIG_DIR/config.ini"
echo "[+] Command: $BIN_PATH"
echo ""
echo "Run using: sync-sl"
