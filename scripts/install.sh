#!/usr/bin/env bash
set -euo pipefail

# KAAL-SHANI-Security cross-platform installer (Linux distros & macOS)
# Detects OS/distribution, installs missing build deps, compiles Rust + native C17/Qt6,
# and installs binaries into ~/.local/bin.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PREFIX="${KAAL_PREFIX:-$HOME/.local}"
OS="$(uname -s)"
ARCH="$(uname -m)"

echo "=== KAAL-SHANI-Security Installer ==="
echo "OS: $OS | Arch: $ARCH | Prefix: $PREFIX"

install_deps_linux() {
  local id="unknown" pretty="Linux"
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    id="${ID:-unknown}"
    pretty="${PRETTY_NAME:-Linux}"
  fi
  echo "Detected distribution: $pretty (id=$id)"

  case "$id" in
    arch|garuda|manjaro|endeavouros|cachyos)
      echo "Installing Arch/Garuda dependencies via pacman..."
      sudo pacman -S --needed --noconfirm \
        base-devel cmake clang llvm libbpf clamav openssl curl qt6-base rustup || true
      ;;
    debian|ubuntu|kali|linuxmint|pop)
      echo "Installing Debian/Ubuntu dependencies via apt-get..."
      sudo apt-get update
      sudo apt-get install -y build-essential cmake ninja-build pkg-config clang llvm \
        libbpf-dev libelf-dev clamav libclamav-dev libssl-dev libcurl4-openssl-dev \
        libsystemd-dev libinput-dev libudev-dev libyara-dev qt6-base-dev
      ;;
    fedora|rhel|rocky|almalinux|centos)
      echo "Installing Fedora/RHEL dependencies via dnf..."
      sudo dnf install -y gcc gcc-c++ cmake ninja-build pkgconf clang llvm \
        libbpf-devel elfutils-libelf-devel clamav clamav-devel openssl-devel \
        libcurl-devel systemd-devel libinput-devel libudev-devel qt6-qtbase-devel
      ;;
    opensuse*|sles)
      echo "Installing openSUSE dependencies via zypper..."
      sudo zypper install -y gcc gcc-c++ cmake ninja pkg-config clang llvm \
        libbpf-devel clamav clamav-devel libopenssl-devel libcurl-devel qt6-base-devel
      ;;
    alpine)
      echo "Installing Alpine dependencies via apk..."
      sudo apk add build-base cmake ninja pkgconf clang llvm openssl-dev curl-dev rust cargo
      ;;
    *)
      echo "Unknown Linux distro '$id' — ensure cmake, C17 compiler, openssl, curl, and cargo are installed."
      ;;
  esac
}

install_deps_macos() {
  echo "Detected macOS: $(sw_vers -productVersion 2>/dev/null || echo unknown)"
  if ! command -v brew >/dev/null 2>&1; then
    echo "Homebrew not found. Install it from https://brew.sh and re-run."
    exit 1
  fi
  brew install cmake pkg-config clamav openssl@3 curl yara rust || true
}

if [ "${SKIP_DEPS:-0}" != "1" ]; then
  if [ "$OS" = "Linux" ]; then
    install_deps_linux
  elif [ "$OS" = "Darwin" ]; then
    install_deps_macos
  else
    echo "Unsupported Unix OS '$OS'; use scripts/install.bat on Windows."
    exit 1
  fi
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "Installing Rust via rustup..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi

echo "Building Rust workspace (release)..."
(cd "$ROOT" && cargo build --release --workspace)

echo "Building native C17 core & Qt6 UI..."
cmake -B "$ROOT/build-native" -S "$ROOT/native" -DCMAKE_BUILD_TYPE=Release
cmake --build "$ROOT/build-native" -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"

mkdir -p "$PREFIX/bin"
for bin in kaal-shani shani-mcp-proxy shani-netguard shani-hwshield; do
  if [ -x "$ROOT/target/release/$bin" ]; then
    install -m 755 "$ROOT/target/release/$bin" "$PREFIX/bin/$bin"
  fi
done
cmake --install "$ROOT/build-native" --prefix "$PREFIX"

if command -v fish >/dev/null 2>&1; then
  fish -c "fish_add_path $PREFIX/bin" >/dev/null 2>&1 || true
fi

echo "Installed KAAL-SHANI-Security to $PREFIX/bin"
echo "Verify: $PREFIX/bin/kaal-shani --version"
