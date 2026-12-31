#!/usr/bin/env bash
set -euo pipefail

# KAAL-SHANI-Security cross-platform uninstaller (Linux distros & macOS)
# Removes installed binaries, symlinks, auto-updater units/plists, desktop entry, and icon.
# Does NOT touch unrelated kaal* tools (e.g., kaaltask, kaal-gpu.service, kaal-router.service).
#
# Usage:
#   ./scripts/uninstall.sh [--purge] [--dry-run] [--prefix DIR]
#
# Flags:
#   --purge       Also remove rules, downloaded signatures, freshclam.conf, feeds, and vaults.
#   --dry-run     Print what would be removed without modifying the system.
#   --prefix DIR  Override install prefix (default: $KAAL_PREFIX or ~/.local).

PREFIX="${KAAL_PREFIX:-$HOME/.local}"
PURGE=0
DRY_RUN=0
OS="$(uname -s)"

while [ $# -gt 0 ]; do
  case "$1" in
    --purge) PURGE=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --prefix)
      if [ $# -lt 2 ]; then
        echo "ERROR: --prefix requires a directory argument" >&2
        exit 2
      fi
      PREFIX="$2"
      shift
      ;;
    -h|--help)
      sed -n '4,14p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "ERROR: unknown option '$1'" >&2
      exit 2
      ;;
  esac
  shift
done

run_cmd() {
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

remove_path() {
  local target="$1"
  if [ -e "$target" ] || [ -L "$target" ]; then
    echo "Removing: $target"
    run_cmd rm -rf "$target"
  fi
}

echo "=== KAAL-SHANI-Security Uninstaller ==="
echo "OS: $OS | Prefix: $PREFIX | Purge data: $PURGE | Dry-run: $DRY_RUN"

# 1. Stop and remove auto-updater / daemon services
if [ "$OS" = "Linux" ] && command -v systemctl >/dev/null 2>&1; then
  USER_SYSTEMD_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  for unit in kaal-updater.timer kaal-updater.service kaalclamav.service; do
    if [ -e "$USER_SYSTEMD_DIR/$unit" ] || systemctl --user list-unit-files "$unit" >/dev/null 2>&1; then
      echo "Stopping/disabling user unit: $unit"
      if [ "$DRY_RUN" = "1" ]; then
        echo "[dry-run] systemctl --user disable --now $unit"
      else
        systemctl --user disable --now "$unit" >/dev/null 2>&1 || true
      fi
    fi
    remove_path "$USER_SYSTEMD_DIR/$unit"
  done
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] systemctl --user daemon-reload"
  else
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi

  # Remove system-level units only when running as root
  if [ "$(id -u)" -eq 0 ]; then
    for unit in kaal-updater.timer kaal-updater.service kaalclamav.service; do
      if [ -e "/etc/systemd/system/$unit" ]; then
        echo "Stopping/disabling system unit: $unit"
        if [ "$DRY_RUN" = "1" ]; then
          echo "[dry-run] systemctl disable --now $unit"
        else
          systemctl disable --now "$unit" >/dev/null 2>&1 || true
        fi
        remove_path "/etc/systemd/system/$unit"
      fi
    done
    if [ "$DRY_RUN" = "1" ]; then
      echo "[dry-run] systemctl daemon-reload"
    else
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
  else
    for unit in kaal-updater.timer kaal-updater.service kaalclamav.service; do
      if [ -e "/etc/systemd/system/$unit" ]; then
        echo "Note: /etc/systemd/system/$unit exists; re-run with sudo to remove system-level unit."
      fi
    done
  fi
elif [ "$OS" = "Darwin" ]; then
  for plist in \
    "$HOME/Library/LaunchAgents/com.kaalclamav.updater.plist" \
    "$HOME/Library/LaunchAgents/com.kaalshani.updater.plist" \
    "$HOME/Library/LaunchAgents/com.kaalclamav.daemon.plist"; do
    if [ -e "$plist" ]; then
      echo "Unloading launchd agent: $plist"
      if [ "$DRY_RUN" = "1" ]; then
        echo "[dry-run] launchctl bootout gui/$(id -u) $plist"
      else
        launchctl bootout "gui/$(id -u)" "$plist" >/dev/null 2>&1 || launchctl unload "$plist" >/dev/null 2>&1 || true
      fi
      remove_path "$plist"
    fi
  done
fi

# 2. Remove installed binaries and symlinks (current and legacy names)
for bin in \
  kaal-security-agent \
  kaal-security-agent-ui \
  kaal-shani \
  shani-mcp-proxy \
  shani-netguard \
  shani-hwshield \
  kaal-updater \
  kaal-shani-ui \
  kaalclamav \
  kaalclamav-ui \
  KaalClam; do
  remove_path "$PREFIX/bin/$bin"
done

# 3. Remove desktop entries and icons (current and legacy names)
for path in \
  "$PREFIX/share/applications/kaal-security-agent.desktop" \
  "$PREFIX/share/applications/kaalclamav.desktop" \
  "$PREFIX/share/applications/kaal-shani.desktop" \
  "$PREFIX/share/icons/hicolor/256x256/apps/kaal-security-agent.png" \
  "$PREFIX/share/icons/hicolor/256x256/apps/kaalclamav.png" \
  "$PREFIX/share/icons/hicolor/256x256/apps/kaal-shani.png"; do
  remove_path "$path"
done

# 4. Optionally purge rules, downloaded signatures, freshclam.conf, feeds, and vaults
if [ "$PURGE" = "1" ]; then
  for dir in \
    "$PREFIX/share/kaalclamav" \
    "${XDG_DATA_HOME:-$HOME/.local/share}/kaalclam" \
    "${XDG_DATA_HOME:-$HOME/.local/share}/kaalclamav" \
    "${XDG_DATA_HOME:-$HOME/.local/share}/kaal-shani" \
    "${XDG_CONFIG_HOME:-$HOME/.config}/kaalclamav" \
    "${XDG_CONFIG_HOME:-$HOME/.config}/kaal-shani" \
    "${XDG_RUNTIME_DIR:-/tmp}/kaalclamav"; do
    remove_path "$dir"
  done
else
  echo "Kept rules/signatures/config data. Re-run with --purge to remove them too."
fi

echo "Uninstall complete."
