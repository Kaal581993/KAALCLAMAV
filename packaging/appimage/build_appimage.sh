#!/usr/bin/env bash
set -euo pipefail
cmake -S native -B build-appimage -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_BUILD_TYPE=Release
cmake --build build-appimage -j
DESTDIR="$(pwd)/AppDir" cmake --install build-appimage
mkdir -p AppDir/usr/share/applications
cp packaging/appimage/kaal-security-agent.desktop AppDir/usr/share/applications/
# Run linuxdeploy + linuxdeploy-plugin-qt if installed:
if command -v linuxdeploy >/dev/null 2>&1; then
  linuxdeploy --appdir AppDir --desktop-file AppDir/usr/share/applications/kaal-security-agent.desktop --output appimage
else
  echo "AppDir prepared at $(pwd)/AppDir; install linuxdeploy + linuxdeploy-plugin-qt to emit .AppImage"
fi
