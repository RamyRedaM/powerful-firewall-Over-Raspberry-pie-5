#!/usr/bin/env bash
# Family Firewall preflight: READ-ONLY hardware and network report.
# Safe to run at any time. Changes nothing.
#   sudo ./installer/preflight.sh            (sudo only needed for SMART data)
set -uo pipefail

B=$'\033[1m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; N=$'\033[0m'
ok()   { printf "  ${G}OK${N}    %s\n" "$*"; }
warn() { printf "  ${Y}CHECK${N} %s\n" "$*"; WARN=$((WARN+1)); }
bad()  { printf "  ${R}FAIL${N}  %s\n" "$*"; FAIL=$((FAIL+1)); }
hdr()  { printf "\n${B}%s${N}\n" "$*"; }
WARN=0; FAIL=0
have() { command -v "$1" >/dev/null 2>&1; }

hdr "System"
MODEL=$(tr -d '\0' </proc/device-tree/model 2>/dev/null || echo "unknown")
echo "  Model:      $MODEL"
[[ "$MODEL" == *"Raspberry Pi 5"* ]] && ok "Raspberry Pi 5 detected" || warn "Not a Raspberry Pi 5 ($MODEL). Continue only if you know it is compatible."
. /etc/os-release 2>/dev/null || true
echo "  OS:         ${PRETTY_NAME:-unknown}"
echo "  Kernel:     $(uname -r) ($(uname -m))"
[[ "$(uname -m)" == "aarch64" ]] && ok "64-bit OS" || bad "A 64-bit OS (aarch64) is required"
[[ "${VERSION_ID:-0}" -ge 12 ]] 2>/dev/null && ok "Debian ${VERSION_ID} based" || warn "Expected Raspberry Pi OS based on Debian 12 (Bookworm) or 13 (Trixie)"
MEM=$(awk '/MemTotal/{printf "%.1f", $2/1024/1024}' /proc/meminfo)
echo "  Memory:     ${MEM} GB"
echo "  Uptime:     $(uptime -p 2>/dev/null)"
TEMP=$(awk '{printf "%.1f", $1/1000}' /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo "?")
echo "  CPU temp:   ${TEMP} C"
if have vcgencmd; then
  T=$(vcgencmd get_throttled 2>/dev/null | cut -d= -f2)
  [[ "$T" == "0x0" ]] && ok "No under-voltage or throttling ($T)" || warn "Throttling flags $T: use the official 27 W USB-C supply and active cooling"
fi
if have timedatectl; then
  echo "  Timezone:   $(timedatectl show -p Timezone --value 2>/dev/null)"
  [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" == "yes" ]] && ok "Clock synchronised" || warn "Clock not synchronised yet (schedules depend on it)"
fi

hdr "Storage"
ROOTDEV=$(findmnt -no SOURCE / 2>/dev/null)
echo "  Root:       $ROOTDEV ($(findmnt -no FSTYPE / 2>/dev/null))"
df -h / | awk 'NR==2{print "  Space:      "$4" free of "$2" ("$5" used)"}'
case "$ROOTDEV" in
  /dev/nvme*) ok "Booting from NVMe SSD" ;;
  /dev/sd*)   ok "Booting from USB SSD" ;;
  /dev/mmcblk*) warn "Booting from microSD. An SSD is strongly recommended for logs and the database" ;;
  *) warn "Could not identify the boot device" ;;
esac
DISK=$(lsblk -no PKNAME "$ROOTDEV" 2>/dev/null | head -1)
[[ -n "$DISK" ]] && echo "  Disk model: $(lsblk -dno MODEL,SIZE /dev/$DISK 2>/dev/null)"
if have smartctl && [[ $EUID -eq 0 && -n "$DISK" ]]; then
  smartctl -H /dev/$DISK 2>/dev/null | grep -iE "overall|result" | sed 's/^/  SMART:      /' || true
else
  echo "  SMART:      (install smartmontools and run with sudo to see drive health)"
fi

hdr "Network interfaces"
for IF in $(ls /sys/class/net | grep -vE '^(lo|docker|veth|br-|wlan)'); do
  DRV=$(basename "$(readlink -f /sys/class/net/$IF/device/driver 2>/dev/null)" 2>/dev/null)
  SPD=$(cat /sys/class/net/$IF/speed 2>/dev/null || echo "?")
  STATE=$(cat /sys/class/net/$IF/operstate 2>/dev/null)
  MAC=$(cat /sys/class/net/$IF/address 2>/dev/null)
  ADDR=$(ip -4 -o addr show dev "$IF" 2>/dev/null | awk '{print $4}' | paste -sd, -)
  printf "  %-8s %-6s %6s Mb/s  driver=%-12s mac=%s  ipv4=%s\n" "$IF" "$STATE" "$SPD" "${DRV:-?}" "$MAC" "${ADDR:-none}"
  if [[ -e /sys/class/net/$IF/device ]]; then
    USBPATH=$(readlink -f /sys/class/net/$IF/device)
    if [[ "$USBPATH" == *usb* ]]; then
      SPEEDUSB=$(cat "$USBPATH/../speed" 2>/dev/null || echo "?")
      echo "           USB adapter on a ${SPEEDUSB} Mb/s USB link $( [[ "$SPEEDUSB" == "5000" || "$SPEEDUSB" == "10000" ]] && echo '(USB 3, good)' || echo '(plug into a blue USB 3 port)')"
    fi
  fi
done
NIF=$(ls /sys/class/net | grep -cE '^(eth|enx|end|enp)')
if [[ $NIF -ge 2 ]]; then ok "$NIF Ethernet ports: gateway mode (strongest) is possible"
else warn "1 Ethernet port: single-port mode only. Add a USB 3 Gigabit adapter (RTL8153 / RTL8156B / AX88179) for gateway mode"; fi
if ls /sys/class/net | grep -q '^wlan'; then echo "  Wi-Fi:      present (the firewall does not use the Pi's Wi-Fi)"; fi

hdr "Routing and DNS"
DEF=$(ip -4 route show default 2>/dev/null | head -1)
echo "  Default route: ${DEF:-none}"
GW=$(awk '{print $3}' <<<"$DEF")
echo "  DNS servers:   $(grep -E '^nameserver' /etc/resolv.conf 2>/dev/null | awk '{print $2}' | paste -sd' ' -)"
FWD=$(sysctl -n net.ipv4.ip_forward 2>/dev/null)
[[ "$FWD" == "1" ]] && echo "  IPv4 forwarding: on (the Pi is routing)" || echo "  IPv4 forwarding: off (the Pi is not routing yet)"
V6=$(ip -6 -o addr show scope global 2>/dev/null | awk '{print $2": "$4}' | paste -sd' ' -)
if [[ -n "$V6" ]]; then warn "Global IPv6 present ($V6). Your router hands out IPv6. In single-port mode you must turn IPv6 off on the router, or devices can bypass the firewall"
else ok "No global IPv6 on this host"; fi
if [[ -n "$GW" ]]; then
  if ping -c1 -W2 "$GW" >/dev/null 2>&1; then ok "Gateway $GW answers"; else warn "Gateway $GW does not answer ping"; fi
  GWMAC=$(ip neigh show "$GW" 2>/dev/null | awk '{print $5}')
  echo "  Gateway MAC:   ${GWMAC:-unknown}"
  echo "  Router mode:   $GW is the default gateway today, so it is acting as your router (NAT, probably DHCP)."
  echo "                 This cannot be confirmed from here; check its admin page for 'AP / bridge mode' and 'DHCP server'."
fi
if have nmap && [[ $EUID -eq 0 ]]; then
  echo "  DHCP servers on the LAN:"
  nmap --script broadcast-dhcp-discover 2>/dev/null | grep -E "Server Identifier|Router|Domain Name Server" | sed 's/^/    /'
else
  echo "  DHCP servers:  (sudo apt install nmap, then re-run with sudo to list DHCP servers on the LAN)"
fi
if ss -lun 2>/dev/null | grep -qE ':53\s'; then warn "Something already listens on port 53: $(ss -lunp 2>/dev/null | awk '/:53 /{print $NF}' | head -1). Pi-hole or another DNS server must be removed first"; else ok "Port 53 is free"; fi
if ss -lun 2>/dev/null | grep -qE ':67\s'; then warn "Something already listens on DHCP port 67"; else ok "Port 67 is free"; fi

hdr "Internet"
if curl -s -m 5 -o /dev/null https://github.com; then ok "Internet reachable (needed for packages and AdGuard Home)"; else bad "Cannot reach the internet"; fi

hdr "Network management"
if systemctl is-active --quiet NetworkManager; then ok "NetworkManager is in use (the installer uses nmcli)"
else warn "NetworkManager is not active. The network step must be done by hand (see docs/network-topology.md)"; fi
systemctl is-active --quiet nftables && echo "  nftables.service is active (the installer disables it; Family Firewall loads its own rules)"

hdr "Summary"
echo "  $FAIL problem(s), $WARN item(s) to check."
[[ $FAIL -eq 0 ]] && echo "  You can run: sudo ./installer/install.sh" || echo "  Fix the problems above first."
exit 0
