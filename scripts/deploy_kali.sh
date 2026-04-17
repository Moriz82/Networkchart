#!/usr/bin/env bash
# Sync Networkchart to the Kali capture host and install/refresh deps in its venv.
# Run from the project root.
set -euo pipefail

KALI_USER="${KALI_USER:-kali}"
KALI_HOST="${KALI_HOST:?set KALI_HOST to the IP of your capture host, e.g. export KALI_HOST=192.168.1.100}"
KALI_KEY="${KALI_KEY:-$HOME/.ssh/id_kali}"
KALI_PATH="${KALI_PATH:-/home/kali/networkchart}"

SSH="ssh -i $KALI_KEY $KALI_USER@$KALI_HOST"

echo "[deploy] rsync project -> $KALI_HOST:$KALI_PATH"
rsync -az --delete \
    --exclude '.venv' \
    --exclude '.pytest_cache' \
    --exclude '__pycache__' \
    --exclude '*.pyc' \
    --exclude '.DS_Store' \
    --exclude 'wheels' \
    -e "ssh -i $KALI_KEY" \
    ./ "$KALI_USER@$KALI_HOST:$KALI_PATH/"

echo "[deploy] downloading Linux wheels for the deps"
mkdir -p /tmp/networkchart-wheels
.venv/bin/pip download --quiet \
    --dest /tmp/networkchart-wheels \
    --platform manylinux2014_aarch64 \
    --python-version 3.13 \
    --only-binary=:all: \
    --implementation cp \
    scapy fastapi 'uvicorn[standard]' websockets psutil pytest pytest-asyncio httpx >/dev/null

echo "[deploy] rsync wheels"
rsync -az -e "ssh -i $KALI_KEY" /tmp/networkchart-wheels/ "$KALI_USER@$KALI_HOST:$KALI_PATH/wheels/"

echo "[deploy] (re)create venv on Kali and install"
$SSH "cd $KALI_PATH && \
    (test -d .venv || python3 -m venv .venv) && \
    .venv/bin/pip install --quiet --no-index --find-links wheels \
        scapy fastapi uvicorn websockets psutil uvloop httptools watchfiles \
        pyyaml python-dotenv pytest pytest-asyncio httpx 2>&1 | tail -5"

echo "[deploy] running test suite on Kali"
$SSH "cd $KALI_PATH && .venv/bin/python -m pytest tests/ 2>&1 | tail -5"

cat <<EOF

[deploy] done.

  To start the dashboard on Kali (needs sudo for raw sockets):
    ssh -i $KALI_KEY $KALI_USER@$KALI_HOST
    cd $KALI_PATH
    sudo .venv/bin/python -m networkchart --host 0.0.0.0 -i wlan0

  Then from the Mac browser open:
    http://$KALI_HOST:8088/
EOF
