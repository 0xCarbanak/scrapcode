#!/usr/bin/env bash
set -euo pipefail

# Scrapcode C2 — build environment setup
# Installs: Rust toolchain, MinGW cross-compiler, osslsigncode, and all deps.
# Supports: Amazon Linux 2023, Ubuntu/Debian, Kali Linux
# Usage: bash setup.sh

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "  ${GREEN}[+]${NC} $*"; }
warn()  { echo -e "  ${YELLOW}[*]${NC} $*"; }
err()   { echo -e "  ${RED}[!]${NC} $*"; }

echo
echo "  SCRAPCODE C2 — ENVIRONMENT SETUP"
echo "  ─────────────────────────────────"
echo

# ── Detect distro ───────────────────────────────────────────────────
if [ -f /etc/os-release ]; then
    . /etc/os-release
    DISTRO="$ID"
else
    DISTRO="unknown"
fi
info "Detected: $DISTRO"

# ── Package manager ────────────────────────────────────────────────
install_pkg() {
    case "$DISTRO" in
        amzn|amazonlinux)
            sudo yum install -y "$@" ;;
        ubuntu|debian|kali)
            sudo apt-get update -qq && sudo apt-get install -y "$@" ;;
        fedora)
            sudo dnf install -y "$@" ;;
        arch|manjaro)
            sudo pacman -S --noconfirm "$@" ;;
        *)
            err "Unsupported distro: $DISTRO — install manually: $*"
            return 1 ;;
    esac
}

# ── 1. System dependencies ────────────────────────────────────────
warn "Installing system dependencies..."

case "$DISTRO" in
    amzn|amazonlinux)
        install_pkg gcc gcc-c++ make cmake openssl-devel zlib-devel git pkg-config ;;
    ubuntu|debian|kali)
        install_pkg build-essential cmake libssl-dev zlib1g-dev git pkg-config ;;
    fedora)
        install_pkg gcc gcc-c++ cmake openssl-devel zlib-devel git pkg-config ;;
    *)
        err "Install gcc, cmake, openssl-dev, zlib-dev, git manually" ;;
esac

# ── 2. Rust toolchain ─────────────────────────────────────────────
if command -v rustup &>/dev/null; then
    info "Rust already installed: $(rustc --version 2>/dev/null || echo 'unknown')"
    rustup update stable 2>/dev/null || true
else
    warn "Installing Rust toolchain..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    source "$HOME/.cargo/env"
    info "Rust installed: $(rustc --version)"
fi

# Add Windows cross-compile target
warn "Adding Windows cross-compile target..."
rustup target add x86_64-pc-windows-gnu
info "Target x86_64-pc-windows-gnu ready"

# ── 3. MinGW-w64 cross-compiler ───────────────────────────────────
MINGW_DIR="/opt/x86_64-w64-mingw32-cross"
MINGW_GCC="$MINGW_DIR/bin/x86_64-w64-mingw32-gcc"

if [ -x "$MINGW_GCC" ]; then
    info "MinGW already installed at $MINGW_DIR"
else
    warn "Installing MinGW-w64 from musl.cc..."
    sudo mkdir -p /opt
    curl -L https://musl.cc/x86_64-w64-mingw32-cross.tgz | sudo tar xz -C /opt/
    info "MinGW installed at $MINGW_DIR"
fi

# Ensure cargo config points to the linker
CARGO_CONFIG_DIR="$(pwd)/.cargo"
CARGO_CONFIG="$CARGO_CONFIG_DIR/config.toml"
mkdir -p "$CARGO_CONFIG_DIR"

if [ -f "$CARGO_CONFIG" ] && grep -q "x86_64-pc-windows-gnu" "$CARGO_CONFIG"; then
    info "Cargo cross-compile config already set"
else
    warn "Configuring cargo linker for Windows cross-compilation..."
    cat >> "$CARGO_CONFIG" <<EOF

[target.x86_64-pc-windows-gnu]
linker = "$MINGW_GCC"
EOF
    info "Cargo config updated: $CARGO_CONFIG"
fi

# ── 4. osslsigncode (Authenticode signing) ─────────────────────────
if command -v osslsigncode &>/dev/null; then
    info "osslsigncode already installed: $(osslsigncode --version 2>&1 | head -1)"
else
    warn "Building osslsigncode from source..."
    OSSLSIGN_TMP=$(mktemp -d)
    git clone --depth 1 https://github.com/mtrojnar/osslsigncode.git "$OSSLSIGN_TMP/osslsigncode"
    mkdir -p "$OSSLSIGN_TMP/osslsigncode/build"
    cd "$OSSLSIGN_TMP/osslsigncode/build"
    cmake ..
    make -j"$(nproc)"
    sudo cp osslsigncode /usr/local/bin/
    cd - >/dev/null
    rm -rf "$OSSLSIGN_TMP"
    info "osslsigncode installed: $(osslsigncode --version 2>&1 | head -1)"
fi

# ── 5. Verify everything ──────────────────────────────────────────
echo
echo "  ── Verification ──"
echo

FAIL=0
for tool in rustc cargo x86_64-w64-mingw32-gcc openssl osslsigncode; do
    if [ "$tool" = "x86_64-w64-mingw32-gcc" ]; then
        if [ -x "$MINGW_GCC" ]; then
            info "$tool: $($MINGW_GCC --version | head -1)"
        else
            err "$tool: NOT FOUND"; FAIL=1
        fi
    elif command -v "$tool" &>/dev/null; then
        case "$tool" in
            rustc)        info "$tool: $(rustc --version)" ;;
            cargo)        info "$tool: $(cargo --version)" ;;
            openssl)      info "$tool: $(openssl version)" ;;
            osslsigncode) info "$tool: $(osslsigncode --version 2>&1 | head -1)" ;;
        esac
    else
        err "$tool: NOT FOUND"; FAIL=1
    fi
done

echo
if [ "$FAIL" -eq 0 ]; then
    info "All tools ready. Build with:"
    echo
    echo "    cargo run -p builder -- \\"
    echo "      --url https://c2.example.com:443 \\"
    echo "      --key <64-char-hex-psk> \\"
    echo "      --profile azure-cdn \\"
    echo "      --sign \\"
    echo "      -o implant.exe"
    echo
else
    err "Some tools are missing — check errors above"
    exit 1
fi
