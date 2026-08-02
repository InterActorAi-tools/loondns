#!/usr/bin/env bash
# One-shot host prep for LoonDNS on a fresh Ubuntu box (Oracle Cloud etc).
# Installs Docker + compose, and opens the ports LoonDNS needs at the OS
# firewall (Oracle's Ubuntu image blocks everything but SSH by default).
#
#   curl -fsSL ... | bash      # or: bash deploy/bootstrap.sh
set -euo pipefail

echo ">> Installing Docker…"
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
fi
sudo usermod -aG docker "$USER" || true

echo ">> Opening firewall ports (53 udp+tcp, 80, 443)…"
sudo iptables -I INPUT -p udp --dport 53  -j ACCEPT
sudo iptables -I INPUT -p tcp --dport 53  -j ACCEPT
sudo iptables -I INPUT -p tcp --dport 80  -j ACCEPT
sudo iptables -I INPUT -p tcp --dport 443 -j ACCEPT
# Persist across reboots.
sudo apt-get update -y && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y netfilter-persistent iptables-persistent
sudo netfilter-persistent save

echo ">> Done. Remember to also allow 53/80/443 in the Oracle VCN Security List."
echo ">> Log out and back in (or run 'newgrp docker') so docker works without sudo."
