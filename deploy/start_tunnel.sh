#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# start_tunnel.sh - Reliably start or refresh the SSH tunnel from Kali to
# the target Oracle Ubuntu server (botfarm).
#
# Maps local Kali port 8085 -> botfarm loopback port 8081.
# ---------------------------------------------------------------------------
set -euo pipefail

echo "[tunnel] Checking connection to botfarm..."

# Kill any orphaned tunnels on port 8085
pkill -f "8085:127.0.0.1:8081" 2>/dev/null || true

# Check if master socket is alive; if dead, remove stale socket
SOCKET="$HOME/.ssh/cm-ubuntu@144.24.114.224:22"
if [ -S "$SOCKET" ]; then
    if ! ssh -O check botfarm 2>/dev/null; then
        echo "[tunnel] Removing stale master socket..."
        rm -f "$SOCKET"
    fi
fi

# Launch background tunnel
ssh -f -N -L 8085:127.0.0.1:8081 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 botfarm

sleep 1

# Verify HTTP response
HTTP_CODE="$(curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8085/dashboard.html 2>/dev/null || echo "failed")"

if [ "$HTTP_CODE" = "200" ]; then
    echo "===================================================================="
    echo "  [SUCCESS] SSH Tunnel is active and healthy!"
    echo "===================================================================="
    echo "  • Student Portal      : http://127.0.0.1:8085/index.php"
    echo "  • Forensic Dashboard  : http://127.0.0.1:8085/dashboard.html"
    echo "===================================================================="
else
    echo "[!] Warning: HTTP test returned '${HTTP_CODE}'. Retrying in 2s..."
    sleep 2
    curl -sI http://127.0.0.1:8085/dashboard.html || true
fi
