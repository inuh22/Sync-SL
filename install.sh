#!/usr/bin/env bash

set -euo pipefail

APP_NAME="sync-sl"
INSTALL_DIR="/opt/$APP_NAME"
VENV_DIR="$INSTALL_DIR/.venv"
CONFIG_DIR="/etc/$APP_NAME"
BIN_PATH="/usr/local/bin/$APP_NAME"
SYSTEMD_DIR="/etc/systemd/system"

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="python3"
WITH_SYSTEMD=false
FRESH_CONFIG=false

usage() {
    cat <<'EOF'
Usage: sudo ./install.sh [OPTIONS]

Install Sync_SL into /opt/sync-sl/.venv and link /usr/local/bin/sync-sl.

Options:
  --with-systemd    Install and enable sync-sl.service and sync-sl.timer
  --python PATH     Python 3.10+ interpreter to use (default: python3)
  -h, --help        Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --with-systemd)
            WITH_SYSTEMD=true
            shift
            ;;
        --python)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "[X] --python requires a path argument"
                usage
                exit 1
            fi
            PYTHON_BIN="$2"
            shift 2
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

print_venv_install_hint() {
    local os_id=""
    local os_like=""
    local py_mm=""

    if [[ -r /etc/os-release ]]; then
        os_id="$(grep -E '^ID=' /etc/os-release | head -n 1 | cut -d= -f2- | tr -d '"' || true)"
        os_like="$(grep -E '^ID_LIKE=' /etc/os-release | head -n 1 | cut -d= -f2- | tr -d '"' || true)"
    fi
    py_mm="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || echo "3")"

    echo "[!] Python venv/ensurepip support is missing for $PYTHON_BIN."
    case " $os_id $os_like " in
        *" debian "*|*" ubuntu "*)
            echo "[!] Install it with: sudo apt-get update && sudo apt-get install -y python${py_mm}-venv python3-venv"
            ;;
        *" rhel "*|*" fedora "*|*" centos "*|*" rocky "*|*" almalinux "*)
            echo "[!] Install it with: sudo dnf install -y python3-pip"
            ;;
        *" arch "*)
            echo "[!] Install it with: sudo pacman -S python"
            ;;
        *" alpine "*)
            echo "[!] Install it with: sudo apk add python3 py3-pip"
            ;;
        *)
            echo "[!] Please install your distribution's python3-venv / ensurepip package and re-run ./install.sh"
            ;;
    esac
}

check_python_and_venv() {
    if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
        echo "[X] Python interpreter not found: $PYTHON_BIN"
        exit 1
    fi

    local py_ver=""
    py_ver="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
    if ! "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
        echo "[X] Python 3.10+ is required (found $PYTHON_BIN $py_ver)."
        echo "[!] Tip: pass a newer interpreter with: sudo ./install.sh --python /usr/bin/python3.12"
        exit 1
    fi

    if ! "$PYTHON_BIN" -c 'import venv, ensurepip' >/dev/null 2>&1; then
        print_venv_install_hint
        exit 1
    fi

    echo "[+] Using Python $py_ver ($PYTHON_BIN)"
}

venv_is_healthy() {
    local venv_python="$VENV_DIR/bin/python"
    local venv_mm=""
    local target_mm=""
    [[ -x "$venv_python" ]] || return 1
    "$venv_python" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1 || return 1
    venv_mm="$("$venv_python" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null)" || return 1
    target_mm="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null)" || return 1
    [[ "$venv_mm" == "$target_mm" ]] || return 1
    "$venv_python" -m pip --version >/dev/null 2>&1 || return 1
    return 0
}

echo "[/] Installing Sync_SL..."

# Require root
if [[ "$EUID" -ne 0 ]]; then
    echo "[X] Please run: sudo ./install.sh"
    exit 1
fi

# Check required files
required_files=(pyproject.toml config.ini.example src/sync_sl/app.py)
if [[ "$WITH_SYSTEMD" == true ]]; then
    required_files+=(systemd/sync-sl.service systemd/sync-sl.timer)
fi

for file in "${required_files[@]}"; do
    if [[ ! -f "$SOURCE_DIR/$file" ]]; then
        echo "[X] Missing required file: $file"
        exit 1
    fi
done

if [[ "$WITH_SYSTEMD" == true ]]; then
    if ! command -v systemctl >/dev/null 2>&1 || [[ ! -d /run/systemd/system ]]; then
        echo "[X] --with-systemd requested, but systemd is not active on this host."
        exit 1
    fi
fi

# Pre-flight Python & venv checks
check_python_and_venv

# Install application & configuration directories
mkdir -p "$INSTALL_DIR"
mkdir -p "$CONFIG_DIR"
chmod 755 "$INSTALL_DIR"
chmod 750 "$CONFIG_DIR"

# Preserve existing configuration
if [[ ! -f "$CONFIG_DIR/config.ini" ]]; then
    install -m 600 "$SOURCE_DIR/config.ini.example" "$CONFIG_DIR/config.ini"
    FRESH_CONFIG=true
    echo "[+] Configuration installed"
else
    echo "[!] Existing configuration preserved"
fi

# Create or self-heal Python virtual environment
if [[ -d "$VENV_DIR" ]] && ! venv_is_healthy; then
    echo "[!] Existing virtual environment is broken or outdated; recreating..."
    rm -rf -- "$VENV_DIR"
fi

if [[ ! -d "$VENV_DIR" ]]; then
    echo "[/] Creating Python virtual environment..."
    if ! "$PYTHON_BIN" -m venv "$VENV_DIR"; then
        rm -rf -- "$VENV_DIR"
        echo "[X] Failed to create virtual environment at $VENV_DIR"
        print_venv_install_hint
        exit 1
    fi
fi

VENV_PYTHON="$VENV_DIR/bin/python"

# Upgrade pip first for reliable manylinux wheel resolution
echo "[/] Upgrading pip in virtual environment..."
"$VENV_PYTHON" -m pip install --upgrade pip

# Install Sync_SL package and dependencies
echo "[/] Installing Sync_SL package..."
"$VENV_PYTHON" -m pip install --upgrade "$SOURCE_DIR"

# Link executable launcher from the virtual environment
echo "[/] Linking command..."
ln -sf "$VENV_DIR/bin/$APP_NAME" "$BIN_PATH"

# Post-install smoke test (must succeed without activating any venv)
echo "[/] Running post-install smoke test..."
if [[ ! -L "$BIN_PATH" || ! -x "$BIN_PATH" ]]; then
    echo "[X] Smoke test failed: $BIN_PATH is not an executable symlink"
    exit 1
fi

INSTALLED_VERSION="$("$BIN_PATH" --version)"
"$VENV_PYTHON" -c 'import cryptography, paramiko, rich, sync_sl'
echo "[+] Smoke test passed: $INSTALLED_VERSION"

# Optional systemd service + timer setup
if [[ "$WITH_SYSTEMD" == true ]]; then
    echo "[/] Installing systemd service and timer..."
    install -m 644 "$SOURCE_DIR/systemd/sync-sl.service" "$SYSTEMD_DIR/sync-sl.service"
    install -m 644 "$SOURCE_DIR/systemd/sync-sl.timer" "$SYSTEMD_DIR/sync-sl.timer"
    systemctl daemon-reload
    systemctl enable --now sync-sl.timer
    echo "[+] Enabled systemd timer: sync-sl.timer (twice daily at 03:00 & 15:00)"
fi

echo ""
echo "[+] Sync_SL installed successfully!"
echo "[+] Application:   $INSTALL_DIR"
echo "[+] Configuration: $CONFIG_DIR/config.ini"
echo "[+] Command:       $BIN_PATH"
if [[ "$WITH_SYSTEMD" == true ]]; then
    echo "[+] Systemd Timer: sync-sl.timer (check with: systemctl list-timers sync-sl.timer)"
fi
echo ""
if [[ "$FRESH_CONFIG" == true ]]; then
    echo "Next steps:"
    echo "  1. Edit $CONFIG_DIR/config.ini with your SSH paths, servers, and domains"
    echo "  2. Validate your config: sudo sync-sl -t"
    echo "  3. Preview changes:      sudo sync-sl --dry-run"
    echo "  4. Run synchronization:  sudo sync-sl"
else
    echo "Run using: sudo sync-sl"
fi
