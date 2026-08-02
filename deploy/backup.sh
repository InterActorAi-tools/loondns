#!/usr/bin/env bash
# Daily LoonDNS Postgres backup. Dumps the db container, gzips it, keeps 14 days.
# Install via cron (see below). Safe to run by hand.
#
#   0 3 * * *  /home/ubuntu/loondns/deploy/backup.sh >> /home/ubuntu/loondns-backups/backup.log 2>&1
set -euo pipefail

APP_DIR=/home/ubuntu/loondns
OUT_DIR=/home/ubuntu/loondns-backups
KEEP_DAYS=14

mkdir -p "$OUT_DIR"
TS=$(date +%Y%m%d-%H%M%S)
FILE="$OUT_DIR/loondns-$TS.sql.gz"

cd "$APP_DIR"
sudo docker compose exec -T db pg_dump -U loondns loondns | gzip > "$FILE"

# Prune old backups.
find "$OUT_DIR" -name 'loondns-*.sql.gz' -mtime +"$KEEP_DAYS" -delete

echo "$(date -Is) backup ok: $FILE ($(du -h "$FILE" | cut -f1))"
