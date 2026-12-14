#!/bin/sh
set -e
mkdir -p /data
chmod 700 /data || true
# миграция имён файлов из старой версии
[ -f /data/synovpn.db ] && [ ! -f /data/wireguard.db ] && mv /data/synovpn.db /data/wireguard.db || true
[ -f /data/synovpn.db-wal ] && [ ! -f /data/wireguard.db-wal ] && mv /data/synovpn.db-wal /data/wireguard.db-wal || true
[ -f /data/synovpn.db-shm ] && [ ! -f /data/wireguard.db-shm ] && mv /data/synovpn.db-shm /data/wireguard.db-shm || true
[ -f /data/secrets.key ] && [ ! -f /data/secret.key ] && mv /data/secrets.key /data/secret.key || true
[ -f /data/auth.key ] && [ ! -f /data/admin.key ] && mv /data/auth.key /data/admin.key || true
[ -f /data/synovpn.log ] && [ ! -f /data/panel.log ] && mv /data/synovpn.log /data/panel.log || true
export SYNOPKG_PKGVAR=/data
python3 /app/app/helper.py >/dev/null 2>&1 &
exec python3 /app/app/server.py
