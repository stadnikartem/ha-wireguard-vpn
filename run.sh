#!/bin/sh
set -e
mkdir -p /data
chmod 700 /data || true
export SYNOPKG_PKGVAR=/data
python3 /app/app/helper.py >/dev/null 2>&1 &
exec python3 /app/app/server.py
