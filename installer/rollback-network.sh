#!/usr/bin/env bash
# Restores the NetworkManager settings saved by ff-cutover. Runs automatically
# 5 minutes after `ff-cutover ip` unless `ff-confirm-network` was run.
set -u
B=/var/lib/family-firewall/network-backup-latest
[[ -d $B ]] || { echo "no network backup found"; exit 1; }
logger -t family-firewall "Reverting network settings from $B (change was not confirmed)"
rm -f /etc/NetworkManager/system-connections/*.nmconnection
cp -a "$B"/. /etc/NetworkManager/system-connections/
chmod 600 /etc/NetworkManager/system-connections/* 2>/dev/null
nmcli con reload
for c in $(nmcli -g NAME con show); do nmcli con up "$c" >/dev/null 2>&1 || true; done
systemctl restart caddy 2>/dev/null || true
