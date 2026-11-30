#!/usr/bin/env bash
# Family Firewall network cutover (installed as /usr/local/sbin/ff-cutover).
# THESE STEPS CHANGE YOUR NETWORK. Run them in order, one at a time:
#
#   sudo ff-cutover            show the checklist and current status (read-only)
#   sudo ff-cutover ip         give the Pi its static IP (auto-reverts in 5 min unless confirmed)
#   sudo ff-confirm-network    keep the new IP (run from the NEW address)
#   sudo ff-cutover dhcp       start the Pi's DHCP server (after you turned the router's DHCP off)
#   sudo ff-cutover undo-dhcp  stop the Pi's DHCP server again (turn the router's DHCP back on)
set -euo pipefail
CONF=/etc/family-firewall/firewall.env
VAR=/var/lib/family-firewall
[[ $EUID -eq 0 ]] || { echo "Run with sudo"; exit 1; }
[[ -f $CONF ]] || { echo "Run installer/install.sh first"; exit 1; }
set -a; . "$CONF"; set +a
PREFIX_LEN=${FF_LAN_CIDR#*/}
B=$'\033[1m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; N=$'\033[0m'
con_of() { nmcli -g GENERAL.CONNECTION device show "$1" 2>/dev/null | head -1; }

status() {
  echo "${B}Family Firewall cutover status (${FF_MODE} mode)${N}"
  local have_ip; have_ip=$(ip -4 -o addr show dev "$FF_LAN_IF" | grep -c " $FF_PI_IP/" || true)
  [[ $have_ip -ge 1 ]] && echo "  ${G}done${N}     Pi has static IP $FF_PI_IP on $FF_LAN_IF" || echo "  ${Y}todo${N}     Pi static IP $FF_PI_IP (sudo ff-cutover ip)"
  systemctl is-active --quiet ff-net-rollback.timer && echo "  ${R}PENDING${N}  IP change not confirmed yet: run sudo ff-confirm-network"
  systemctl is-active --quiet dnsmasq && echo "  ${G}done${N}     Pi DHCP server running" || echo "  ${Y}todo${N}     Pi DHCP server (sudo ff-cutover dhcp)"
  systemctl is-active --quiet ff-policyd && echo "  ${G}done${N}     Firewall rules loaded" || echo "  ${R}down${N}     ff-policyd not running"
  echo
  if [[ $FF_MODE == single ]]; then cat <<TXT
${B}Checklist, single-port mode${N}
  1. Know your router's admin page (often http://$FF_UPSTREAM_GW) and its password.
  2. Give the Pi its static IP:          sudo ff-cutover ip
     Reconnect with: ssh <user>@$FF_PI_IP   then: sudo ff-confirm-network
  3. On the router: reserve or exclude $FF_PI_IP, turn OFF the DHCP server, turn OFF IPv6 on the LAN
     (some routers call it "IPv6 LAN" / "RA" / "DHCPv6").
  4. Start the Pi's DHCP server:          sudo ff-cutover dhcp
  5. Reconnect each device to Wi-Fi (or toggle Wi-Fi off and on). It now gets
     gateway + DNS = $FF_PI_IP. Check the Devices page fills up.
  Undo at any time: turn the router's DHCP back on, then sudo ff-cutover undo-dhcp
TXT
  else cat <<TXT
${B}Checklist, gateway mode${N}
  1. Router/AP: switch to Access Point (bridge) mode, turn its DHCP off. If your ISP router
     is also the modem, put the Pi behind it and change the ISP router's LAN to a different
     subnet than $FF_LAN_CIDR (for example 192.168.100.0/24), and turn its Wi-Fi OFF.
  2. Give the Pi its addresses:          sudo ff-cutover ip
  3. Cables: modem/ISP router -> USB adapter ($FF_WAN_IF); Pi built-in port ($FF_LAN_IF) -> AP or switch.
  4. Start DHCP on the LAN:               sudo ff-cutover dhcp
  5. Reconnect devices. Check the Devices page fills up.
TXT
  fi
}

backup_nm() {
  local d="$VAR/network-backup-$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$d"; cp -a /etc/NetworkManager/system-connections/. "$d/" 2>/dev/null || true
  ln -sfn "$d" "$VAR/network-backup-latest"
  echo "  Network settings backed up to $d"
}

do_ip() {
  systemctl is-active --quiet NetworkManager || { echo "NetworkManager is not running; set the IP by hand (docs/network-topology.md)"; exit 1; }
  local lc; lc=$(con_of "$FF_LAN_IF")
  [[ -n "$lc" ]] || { lc="ff-lan"; nmcli con add type ethernet ifname "$FF_LAN_IF" con-name "$lc" >/dev/null; }
  echo "${B}About to set $FF_LAN_IF ($lc) to $FF_PI_IP/$PREFIX_LEN.${N}"
  echo "  If you are connected over SSH the session will drop. Reconnect to $FF_PI_IP"
  echo "  and run ${B}sudo ff-confirm-network${N} within 5 minutes, or the old settings come back by themselves."
  read -r -p "  Type YES to continue: " a </dev/tty; [[ "$a" == "YES" ]] || { echo "Cancelled"; exit 0; }
  backup_nm
  systemd-run --quiet --unit=ff-net-rollback --on-active=300 /opt/family-firewall/installer/rollback-network.sh
  local cmds="nmcli con mod '$lc' ipv4.method manual ipv4.addresses '$FF_PI_IP/$PREFIX_LEN' ipv4.dns '127.0.0.1' ipv4.ignore-auto-dns yes connection.autoconnect yes"
  if [[ $FF_MODE == single ]]; then
    cmds+=" ipv4.gateway '$FF_UPSTREAM_GW'"
  else
    cmds+=" ipv4.gateway '' ipv4.never-default yes"
    local wc; wc=$(con_of "$FF_WAN_IF")
    [[ -n "$wc" ]] || { wc="ff-wan"; nmcli con add type ethernet ifname "$FF_WAN_IF" con-name "$wc" ipv4.method auto >/dev/null; }
    cmds+="; nmcli con mod '$wc' ipv4.method auto ipv4.ignore-auto-dns yes ipv4.dns '127.0.0.1' connection.autoconnect yes; nmcli con up '$wc' || true"
  fi
  # run detached so an SSH disconnect cannot interrupt it half-way
  systemd-run --quiet --unit="ff-cutover-ip-$(date +%s)" /bin/sh -c "$cmds; nmcli con up '$lc'; sleep 3; systemctl restart caddy ff-web"
  echo "  Applying. Reconnect to $FF_PI_IP now."
}

case "${1:-status}" in
  status) status ;;
  ip) do_ip ;;
  dhcp)
    echo "${B}Start the Pi's DHCP server on $FF_LAN_IF ($FF_DHCP_START to $FF_DHCP_END)?${N}"
    echo "  Only do this after the router's DHCP server is OFF. Two DHCP servers on one network cause random failures."
    read -r -p "  Type YES to continue: " a </dev/tty; [[ "$a" == "YES" ]] || { echo "Cancelled"; exit 0; }
    systemctl enable --now dnsmasq
    sleep 1; systemctl is-active --quiet dnsmasq && echo "  ${G}DHCP running.${N} Reconnect devices to Wi-Fi to pick up the Pi as gateway." || { echo "  dnsmasq failed: journalctl -u dnsmasq"; exit 1; } ;;
  undo-dhcp)
    systemctl disable --now dnsmasq; echo "  Pi DHCP stopped. Turn the router's DHCP server back on now." ;;
  *) sed -n '2,10p' "$0"; exit 2 ;;
esac
