#!/usr/bin/env bash
# Remove Family Firewall and give the network back to your router.
#   sudo ./installer/uninstall.sh           keep data (/var/lib/family-firewall) and AdGuard Home
#   sudo ./installer/uninstall.sh --purge   also delete data, config and AdGuard Home
# BEFORE running: turn your router's DHCP server back on (and AP mode off, in gateway mode).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo"; exit 1; }
PURGE=0; [[ "${1:-}" == "--purge" ]] && PURGE=1
read -r -p "Turned the router's DHCP back on? Type YES to uninstall: " a </dev/tty; [[ "$a" == "YES" ]] || exit 0
systemctl disable --now ff-kiosk ff-kiosk-tty ff-web ff-policyd dnsmasq 2>/dev/null || true
nft delete table inet ff 2>/dev/null || true
rm -f /etc/systemd/system/ff-*.service /etc/dnsmasq.d/family-firewall.conf /etc/sysctl.d/90-family-firewall.conf \
      /usr/local/sbin/ff-* /usr/local/bin/ff-kiosk-browser
[[ -f /etc/caddy/Caddyfile.before-ff ]] && mv /etc/caddy/Caddyfile.before-ff /etc/caddy/Caddyfile && systemctl restart caddy || systemctl disable --now caddy || true
systemctl enable getty@tty1.service 2>/dev/null || true
sysctl -q -w net.ipv4.ip_forward=0 || true
systemctl daemon-reload
if [[ -d /var/lib/family-firewall/network-backup-latest ]]; then
  read -r -p "Restore the network settings saved before cutover? (yes/no) [yes]: " r </dev/tty
  [[ "${r:-yes}" == y* ]] && /opt/family-firewall/installer/rollback-network.sh || true
fi
if [[ $PURGE -eq 1 ]]; then
  /opt/AdGuardHome/AdGuardHome -s uninstall 2>/dev/null || true
  rm -rf /opt/AdGuardHome /var/lib/family-firewall /etc/family-firewall
  userdel ffweb 2>/dev/null || true; userdel -r ffkiosk 2>/dev/null || true
fi
rm -rf /opt/family-firewall
echo "Family Firewall removed.$( [[ $PURGE -eq 0 ]] && echo ' Data kept in /var/lib/family-firewall.')"
