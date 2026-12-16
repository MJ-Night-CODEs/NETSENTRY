#!/usr/bin/env sh
# Prepare a project-local Qt 6 development kit for building the NetSentry GUI
# without root access, on Debian/Ubuntu systems that already have the Qt 6
# runtime libraries installed (any desktop that runs Qt 6 apps does).
#
# It downloads the -dev packages with `apt-get download` (no sudo needed),
# unpacks them into .deps/qt6 and links in the runtime libraries the Qt CMake
# files expect. CMake picks .deps/qt6 up automatically.
#
# If you can use sudo, this is simpler and preferred:
#     sudo apt-get install qt6-base-dev
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DEST="$ROOT/.deps/qt6"
WORK="$ROOT/.deps/download"
PACKAGES="qt6-base-dev qt6-base-dev-tools libgl-dev libglx-dev libopengl-dev libvulkan-dev libegl-dev libxkbcommon-dev"

if ! command -v apt-get >/dev/null 2>&1 || ! command -v dpkg >/dev/null 2>&1; then
  echo "This helper needs apt-get and dpkg (Debian/Ubuntu). Install Qt 6 development files with your package manager instead." >&2
  exit 1
fi
if ! ls /usr/lib/*/libQt6Widgets.so.6 >/dev/null 2>&1; then
  echo "The Qt 6 runtime (libqt6widgets6) is not installed; ask an administrator to install qt6-base-dev." >&2
  exit 1
fi

mkdir -p "$WORK" "$DEST"
cd "$WORK"
echo "Downloading: $PACKAGES"
# shellcheck disable=SC2086
apt-get download $PACKAGES
for deb in ./*.deb; do
  dpkg -x "$deb" "$DEST"
done

# Link every file the Qt CMake package files reference but the -dev packages
# do not ship (the shared libraries themselves live in the runtime packages).
find "$DEST" -name '*.cmake' -exec grep -ho '${_IMPORT_PREFIX}/[^" )]*' {} + 2>/dev/null |
  sed 's|${_IMPORT_PREFIX}/||' | sort -u | while read -r rel; do
    case "$rel" in *'$'*|*'*'*) continue ;; esac
    target="$DEST/usr/$rel"
    system="/usr/$rel"
    if [ ! -e "$target" ] && [ -e "$system" ]; then
      mkdir -p "$(dirname "$target")"
      ln -sf "$system" "$target"
    fi
  done
# Unversioned GL/Vulkan development links point at runtime libraries.
for link in "$DEST"/usr/lib/*/lib*.so; do
  [ -L "$link" ] || continue
  if [ ! -e "$link" ]; then
    name=$(basename "$(readlink "$link")")
    dir=$(dirname "$link")
    system=$(ls /usr/lib/*/"$name" 2>/dev/null | head -n 1 || true)
    [ -n "$system" ] && ln -sf "$system" "$dir/$name"
  fi
done

# Qt's CMake config probes qmake and a mkspec directory; NetSentry needs neither.
triplet=$(dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null || echo x86_64-linux-gnu)
mkdir -p "$DEST/usr/bin" "$DEST/usr/lib/$triplet/qt6/mkspecs/linux-g++"
if [ ! -e "$DEST/usr/bin/$triplet-qmake6" ]; then
  printf '#!/bin/sh\necho "qmake stub (not needed for NetSentry)" >&2; exit 1\n' >"$DEST/usr/bin/$triplet-qmake6"
  chmod +x "$DEST/usr/bin/$triplet-qmake6"
fi

rm -rf "$WORK"
echo "Qt development files are ready in $DEST"
echo "Now configure with: cmake -S . -B build -DNETSENTRY_BUILD_GUI=ON"
