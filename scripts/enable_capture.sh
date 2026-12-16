#!/usr/bin/env sh
# Allow the NetSentry binaries to capture live traffic without running as root.
# Grants only CAP_NET_RAW and CAP_NET_ADMIN to the named executables.
# Re-run after every rebuild: replacing a binary drops its capabilities.
#
#   scripts/enable_capture.sh                 # build/gui/netsentry-gui and build/netsentry
#   scripts/enable_capture.sh path/to/binary  # specific binaries
#
# Only capture on networks you own or are authorised to monitor.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "$#" -eq 0 ]; then
  set -- "$ROOT/build/gui/netsentry-gui" "$ROOT/build/netsentry"
fi
if ! command -v setcap >/dev/null 2>&1; then
  echo "setcap not found; install the libcap2-bin package." >&2
  exit 1
fi
status=0
for bin in "$@"; do
  if [ ! -x "$bin" ]; then
    echo "skipping $bin (not built)" >&2
    continue
  fi
  real=$(readlink -f "$bin")
  echo "Granting packet capture to $real"
  sudo setcap cap_net_raw,cap_net_admin=eip "$real" || status=1
  getcap "$real" || true
done
exit "$status"
