#!/bin/sh
set -e
mkdir -p /data
chmod 700 /data || true
export WGVPN_DATA=/data
python3 /app/app/helper.py >/dev/null 2>&1 &
exec python3 /app/app/server.py
