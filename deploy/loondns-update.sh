#!/usr/bin/env bash
# Minimal LoonDNS dynamic-DNS client. Run from cron:
#   */5 * * * * LOONDNS_SERVER=ddns.example.net LOONDNS_HOST=homelab \
#               LOONDNS_TOKEN=xxxx /opt/loondns/deploy/loondns-update.sh
#
# Sends your current public IP only when it changes (uses dyndns2).
set -euo pipefail

SERVER="${LOONDNS_SERVER:?set LOONDNS_SERVER, e.g. ddns.example.net}"
HOST="${LOONDNS_HOST:?set LOONDNS_HOST, e.g. homelab}"
TOKEN="${LOONDNS_TOKEN:?set LOONDNS_TOKEN}"
STATE="${LOONDNS_STATE:-/tmp/loondns-${HOST}.ip}"

# Discover public IP (let the server auto-detect if this fails).
ip="$(curl -fsS https://api.ipify.org || true)"

last="$(cat "$STATE" 2>/dev/null || true)"
if [[ -n "$ip" && "$ip" == "$last" ]]; then
  exit 0   # unchanged
fi

resp="$(curl -fsS -u "any:${TOKEN}" \
  "https://${SERVER}/nic/update?hostname=${HOST}${ip:+&myip=$ip}")"

echo "$(date -Is) ${HOST} -> ${ip:-auto}: ${resp}"
case "$resp" in
  good*|nochg*) [[ -n "$ip" ]] && echo "$ip" > "$STATE" ;;
  *) echo "update failed: $resp" >&2; exit 1 ;;
esac
