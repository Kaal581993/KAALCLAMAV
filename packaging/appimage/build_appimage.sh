#!/usr/bin/env bash
set -euo pipefail
cmake -B build-appimage -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_BUILD_TYPE=Release
cmake --build build-appimage -j
DESTDIR="$(pwd)/AppDir" cmake --install build-appimage
mkdir -p AppDir/usr/share/applications
cp packaging/appimage/kaalclamav.desktop AppDir/usr/share/applications/
# Run linuxdeploy + linuxdeploy-plugin-qt if installed:
if command -v linuxdeploy >/dev/null 2>&1; then
  linuxdeploy --appdir AppDir --desktop-file AppDir/usr/share/applications/kaalclamav.desktop --output appimage
else
  echo "AppDir prepared at $(pwd)/AppDir; install linuxdeploy + linuxdeploy-plugin-qt to emit .AppImage"
fi
