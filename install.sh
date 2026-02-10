#!/usr/bin/env bash

echo "========================================"
echo " iOS DROP – Setup Installer"
echo "========================================"
echo

INSTALL_PATH="/usr/local/bin/iosdrop"
SCRIPT_NAME="iosdrop.sh"

########################################
# ROOT CHECK
########################################
if [[ $EUID -ne 0 ]]; then
    echo "[!] Please run with sudo"
    echo "Usage: sudo ./install.sh"
    exit 1
fi

########################################
# SCRIPT CHECK
########################################
if [ ! -f "$SCRIPT_NAME" ]; then
    echo "[!] $SCRIPT_NAME not found in current directory"
    exit 1
fi

########################################
# PACKAGE MANAGER DETECTION
########################################
if command -v apt >/dev/null 2>&1; then
    PKG_MANAGER="apt"
elif command -v apt-get >/dev/null 2>&1; then
    PKG_MANAGER="apt-get"
else
    echo "[!] Supported only on Debian/Kali/Ubuntu (apt based systems)"
    exit 1
fi

########################################
# DEPENDENCY LIST
########################################
echo
echo "[+] Checking and installing dependencies..."

install_if_missing() {
    CMD=$1
    PKG=$2

    if command -v "$CMD" >/dev/null 2>&1; then
        echo "    ✔ $CMD already installed"
    else
        echo "    ✘ $CMD missing → Installing ($PKG)..."
        $PKG_MANAGER update -y >/dev/null 2>&1
        $PKG_MANAGER install -y "$PKG"
    fi
}

install_if_missing unzip unzip
install_if_missing strings binutils
install_if_missing file file
install_if_missing grep grep
install_if_missing sort coreutils
install_if_missing plistutil libplist-utils
install_if_missing llvm-objdump llvm

########################################
# INSTALL TOOL
########################################
echo
echo "[+] Installing iosdrop to /usr/local/bin..."

cp "$SCRIPT_NAME" "$INSTALL_PATH"
chmod +x "$INSTALL_PATH"

########################################
# VERIFY
########################################
echo
if command -v iosdrop >/dev/null 2>&1; then
    echo "[+] Installation successful!"
    echo
    echo "Run using:"
    echo "    iosdrop <app.ipa>"
else
    echo "[!] Installation failed"
fi
