#!/usr/bin/env bash
# Start Networkchart on the Kali capture host and open the dashboard.
#
# Usage:
#   ./scripts/start_kali.sh                       # wlan0, promisc only, opens browser
#   ./scripts/start_kali.sh --monitor             # wlan0 in monitor mode
#   ./scripts/start_kali.sh -i eth0               # different interface
#   ./scripts/start_kali.sh --filter "tcp port 443"
#   ./scripts/start_kali.sh --port 9000 --no-open
#
# Ctrl-C cleanly stops the remote sniffer.
set -euo pipefail

KALI_USER="${KALI_USER:-kali}"
KALI_HOST="${KALI_HOST:?set KALI_HOST to the IP of your capture host, e.g. export KALI_HOST=192.168.1.100}"
KALI_KEY="${KALI_KEY:-$HOME/.ssh/id_kali}"
KALI_PATH="${KALI_PATH:-/home/kali/networkchart}"

INTERFACE="wlan0"
MONITOR=0
FILTER=""
PORT=8088
WINDOW=300
OPEN_BROWSER=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        -i|--interface)  INTERFACE="$2"; shift 2 ;;
        -f|--filter)     FILTER="$2"; shift 2 ;;
        -p|--port)       PORT="$2"; shift 2 ;;
        -w|--window)     WINDOW="$2"; shift 2 ;;
        --monitor)       MONITOR=1; shift ;;
        --no-open)       OPEN_BROWSER=0; shift ;;
        -h|--help)
            sed -n '2,11p' "$0"; exit 0 ;;
        *) echo "unknown arg: $1" >&2; exit 1 ;;
    esac
done

SSH="ssh -i $KALI_KEY $KALI_USER@$KALI_HOST"

# --- pre-flight ----------------------------------------------------------
echo "[start] checking SSH to $KALI_HOST"
if ! $SSH 'true' 2>/dev/null; then
    echo "[start] cannot SSH to $KALI_USER@$KALI_HOST with $KALI_KEY" >&2
    exit 1
fi

echo "[start] checking $INTERFACE on $KALI_HOST"
if ! $SSH "ip link show $INTERFACE >/dev/null 2>&1"; then
    echo "[start] interface $INTERFACE not found on $KALI_HOST" >&2
    echo "        available:" >&2
    $SSH "ip -br link" >&2
    exit 1
fi

# --- bring the interface up in the right mode ----------------------------
if [[ "$MONITOR" == "1" ]]; then
    echo "[start] putting $INTERFACE into MONITOR mode"
    $SSH "
        sudo /usr/sbin/rfkill unblock wifi 2>/dev/null || true
        sudo /usr/sbin/ip link set $INTERFACE down
        sudo /usr/sbin/iw dev $INTERFACE set type monitor
        sudo /usr/sbin/ip link set $INTERFACE up
        /usr/sbin/iw dev $INTERFACE info 2>/dev/null | grep -E 'type|channel' || true
    "
else
    echo "[start] bringing $INTERFACE up (managed mode)"
    $SSH "
        sudo /usr/sbin/ip link set $INTERFACE down 2>/dev/null || true
        sudo /usr/sbin/iw dev $INTERFACE set type managed 2>/dev/null || true
        sudo /usr/sbin/ip link set $INTERFACE up || true
        ip -br link show $INTERFACE
    "
fi

# --- pick the URL & maybe open the browser -------------------------------
URL="http://$KALI_HOST:$PORT/"
echo
echo "================================================================"
echo "  dashboard URL : $URL"
echo "  capture iface : $INTERFACE"
echo "  monitor mode  : $([[ $MONITOR == 1 ]] && echo ON || echo off)"
echo "  bpf filter    : ${FILTER:-(none)}"
echo "  rolling window: ${WINDOW}s"
echo "================================================================"
echo

if [[ "$OPEN_BROWSER" == "1" ]]; then
    # Wait until the server is reachable, then open the browser.
    (
        for _ in $(seq 1 30); do
            sleep 1
            if curl -sf -o /dev/null --max-time 1 "$URL"; then
                echo "[start] dashboard is up - opening browser"
                open "$URL" 2>/dev/null || true
                exit 0
            fi
        done
        echo "[start] timed out waiting for dashboard - open $URL manually"
    ) &
fi

# --- start the server (foreground, SSH-attached) -------------------------
# `ssh -t` allocates a TTY so sudo can prompt for the password.
# Ctrl-C in your terminal sends SIGINT down the line and stops the sniffer.
NC_ARGS="--host 0.0.0.0 --port $PORT -i $INTERFACE -w $WINDOW"
[[ -n "$FILTER" ]] && NC_ARGS="$NC_ARGS -f \"$FILTER\""
[[ "$MONITOR" == "1" ]] && NC_ARGS="$NC_ARGS --monitor"

echo "[start] launching networkchart on $KALI_HOST (sudo prompt incoming)"
echo "[start] press Ctrl-C to stop"
echo
exec ssh -tt -i "$KALI_KEY" "$KALI_USER@$KALI_HOST" \
    "cd $KALI_PATH && sudo -p 'sudo password for kali: ' .venv/bin/python -m networkchart $NC_ARGS"
