#!/usr/bin/env bash
# install_service.sh - install and start the continuous detection engine.
#
# Run ON THE TARGET (it manages local systemd state):
#     sudo deploy/install_service.sh              # install + enable + start
#     sudo deploy/install_service.sh --uninstall  # stop + remove
#
# The unit file lives in the repo (deploy/residue-detector.service); this
# script only installs it, so the repo stays the source of truth.
set -euo pipefail

UNIT=residue-detector.service
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$HERE/$UNIT"
DEST="/etc/systemd/system/$UNIT"

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "must run as root (systemd unit installation)" >&2
    exit 1
fi

if [ "${1:-}" = "--uninstall" ]; then
    systemctl stop  "$UNIT" 2>/dev/null || true
    systemctl disable "$UNIT" 2>/dev/null || true
    rm -f "$DEST"
    systemctl daemon-reload
    echo "[service] uninstalled $UNIT"
    exit 0
fi

[ -f "$SRC" ] || { echo "missing $SRC" >&2; exit 1; }

install -m 0644 "$SRC" "$DEST"
systemctl daemon-reload
systemctl enable "$UNIT" >/dev/null
systemctl restart "$UNIT"

sleep 2
echo "[service] installed $UNIT"
systemctl --no-pager --lines=0 status "$UNIT" | sed 's/^/    /'
echo
echo "[service] first status file:"
python3 - <<'PY' 2>/dev/null || true
import json, pathlib
p = pathlib.Path("/var/lib/residue-system/daemon-status.json")
if p.exists():
    d = json.loads(p.read_text())
    print(f"    cycle {d.get('cycles')} at {d.get('scanned_at_iso')} "
          f"({d.get('cycle_seconds')}s), residue={d.get('residue_count')}, "
          f"last={d.get('last_change')}")
else:
    print("    (not written yet; wait one interval)")
PY
