#!/usr/bin/env bash
# Family Firewall installer for Raspberry Pi 5 (Raspberry Pi OS Lite 64-bit).
#
# Phase 1 (this script) is SAFE: it installs software, writes configuration
# and starts the dashboard, but it does NOT change your IP address and does
# NOT start handing out DHCP. Your network keeps working as before.
# Phase 2 is `sudo ff-cutover`, which you run when you are ready.
#
#   sudo ./installer/install.sh                 interactive
#   sudo ./installer/install.sh --config my.env non-interactive, use this config
#   sudo ./installer/install.sh --no-kiosk      skip the Pi screen
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX=/opt/family-firewall
ETC=/etc/family-firewall
VAR=/var/lib/family-firewall
CONF="$ETC/firewall.env"
LOG=/var/log/family-firewall-install.log
KIOSK=ask
GIVEN_CONFIG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --config) GIVEN_CONFIG="$2"; shift 2 ;;
    --no-kiosk) KIOSK=no; shift ;;
    --kiosk) KIOSK=yes; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "Unknown option $1"; exit 2 ;;
  esac
done

B=$'\033[1m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; N=$'\033[0m'
step() { printf "\n${B}==> %s${N}\n" "$*"; }
info() { printf "    %s\n" "$*"; }
die()  { printf "${R}ERROR:${N} %s\n" "$*" >&2; exit 1; }
ask()  { local q="$1" d="$2" a; read -r -p "    $q [$d]: " a </dev/tty || true; echo "${a:-$d}"; }

[[ $EUID -eq 0 ]] || die "Run with sudo: sudo ./installer/install.sh"
[[ "$(uname -m)" == "aarch64" ]] || die "A 64-bit Raspberry Pi OS (aarch64) is required."
exec > >(tee -a "$LOG") 2>&1
echo "Family Firewall install started $(date)"

step "1/10  Preflight (read-only)"
bash "$REPO/installer/preflight.sh" || true

# ------------------------------------------------------------------ config
step "2/10  Configuration"
mkdir -p "$ETC"
if [[ -n "$GIVEN_CONFIG" ]]; then
  install -m 0640 "$GIVEN_CONFIG" "$CONF"
  info "Using $GIVEN_CONFIG"
elif [[ -f "$CONF" ]]; then
  info "Keeping existing $CONF"
else
  NIFS=$(ls /sys/class/net | grep -E '^(eth|enx|end|enp)' | paste -sd' ' -)
  CUR_GW=$(ip -4 route show default | awk '{print $3; exit}')
  CUR_IF=$(ip -4 route show default | awk '{print $5; exit}')
  CUR_NET=$(ip -4 -o addr show dev "${CUR_IF:-eth0}" 2>/dev/null | awk '{print $4; exit}')
  NET=$(python3 -c "import ipaddress,sys; print(ipaddress.ip_interface('${CUR_NET:-192.168.1.2/24}').network)")
  TZ_NOW=$(timedatectl show -p Timezone --value 2>/dev/null || echo "Asia/Dubai")
  info "Ethernet interfaces found: ${NIFS:-none}"
  info "Current gateway: ${CUR_GW:-none} on ${CUR_IF:-?}, network ${NET}"
  echo
  echo "    Topology:"
  echo "      single  = one cable, Pi on your existing LAN (works with what you have)"
  echo "      gateway = Pi between modem and Wi-Fi, needs a USB 3 Ethernet adapter (strongest)"
  MODE=$(ask "Topology (single/gateway)" "single")
  LAN_IF=$(ask "LAN interface" "eth0")
  WAN_IF=eth1
  [[ "$MODE" == "gateway" ]] && WAN_IF=$(ask "WAN interface (USB adapter)" "eth1")
  PI_IP=$(ask "Static IP for the Pi" "192.168.1.53")
  LAN_CIDR=$(ask "LAN subnet" "$NET")
  UP_GW=$(ask "Existing ISP router IP (single mode)" "${CUR_GW:-192.168.1.1}")
  DS=$(python3 -c "import ipaddress; n=ipaddress.ip_network('$LAN_CIDR'); print(n.network_address+100)")
  DE=$(python3 -c "import ipaddress; n=ipaddress.ip_network('$LAN_CIDR'); print(n.network_address+220)")
  DHCP_START=$(ask "DHCP pool start" "$DS")
  DHCP_END=$(ask "DHCP pool end" "$DE")
  TZV=$(ask "Timezone for schedules" "$TZ_NOW")
  FAIL=$(ask "If rules fail to load at boot: closed (kids offline) or open (house online)" "closed")
  sed -e "s|^FF_MODE=.*|FF_MODE=$MODE|" -e "s|^FF_LAN_IF=.*|FF_LAN_IF=$LAN_IF|" -e "s|^FF_WAN_IF=.*|FF_WAN_IF=$WAN_IF|" \
      -e "s|^FF_PI_IP=.*|FF_PI_IP=$PI_IP|" -e "s|^FF_LAN_CIDR=.*|FF_LAN_CIDR=$LAN_CIDR|" -e "s|^FF_UPSTREAM_GW=.*|FF_UPSTREAM_GW=$UP_GW|" \
      -e "s|^FF_DHCP_START=.*|FF_DHCP_START=$DHCP_START|" -e "s|^FF_DHCP_END=.*|FF_DHCP_END=$DHCP_END|" \
      -e "s|^FF_TZ=.*|FF_TZ=$TZV|" -e "s|^FF_FAIL_MODE=.*|FF_FAIL_MODE=$FAIL|" \
      "$REPO/config/firewall.env.example" > "$CONF"
fi
# generated secret for the AdGuard Home API account
if ! grep -qE '^FF_ADGUARD_PASS=.+' "$CONF"; then
  PASS=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 28)
  sed -i "s|^FF_ADGUARD_PASS=.*|FF_ADGUARD_PASS=$PASS|" "$CONF"
fi
set -a; . "$CONF"; set +a
python3 - <<PY || die "Configuration check failed. Fix $CONF and run again."
import ipaddress, sys
lan = ipaddress.ip_network("$FF_LAN_CIDR", strict=False)
for k, v in (("FF_PI_IP", "$FF_PI_IP"), ("FF_DHCP_START", "$FF_DHCP_START"), ("FF_DHCP_END", "$FF_DHCP_END")):
    if ipaddress.ip_address(v) not in lan: sys.exit(f"{k}={v} is outside {lan}")
s, e, pi = map(ipaddress.ip_address, ("$FF_DHCP_START", "$FF_DHCP_END", "$FF_PI_IP"))
if s > e: sys.exit("DHCP start is after DHCP end")
if s <= pi <= e: sys.exit("The Pi's static IP must be outside the DHCP pool")
if "$FF_MODE" == "single" and ipaddress.ip_address("$FF_UPSTREAM_GW") not in lan: sys.exit("Upstream router must be in the LAN subnet")
if "$FF_MODE" not in ("single", "gateway"): sys.exit("FF_MODE must be single or gateway")
print("    configuration OK")
PY
info "Mode $FF_MODE, Pi $FF_PI_IP, LAN $FF_LAN_CIDR, DHCP $FF_DHCP_START to $FF_DHCP_END, TZ $FF_TZ"
timedatectl set-timezone "$FF_TZ" 2>/dev/null || true

# ------------------------------------------------------------------ packages
step "3/10  Packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q python3 python3-venv python3-pip nftables dnsmasq caddy curl ca-certificates iproute2 \
  ieee-data conntrack rsync smartmontools nmap
# dnsmasq must not start until cutover (two DHCP servers on one LAN is a mess)
systemctl disable --now dnsmasq 2>/dev/null || true
# Debian's nftables.service flushes the whole ruleset at boot; ff-policyd owns the rules
systemctl disable --now nftables 2>/dev/null || true

if [[ "$KIOSK" == "ask" ]]; then
  K=$(ask "Install the Pi screen (kiosk) for a connected display? (yes/no)" "yes"); [[ "$K" == y* ]] && KIOSK=yes || KIOSK=no
fi
if [[ "$KIOSK" == "yes" ]]; then
  apt-get install -y -q cage fonts-dejavu-core || die "Could not install cage"
  apt-get install -y -q chromium 2>/dev/null || apt-get install -y -q chromium-browser || die "Could not install Chromium"
fi

# ------------------------------------------------------------------ users & files
step "4/10  Users, folders and code"
id ffweb >/dev/null 2>&1 || useradd --system --home "$VAR" --shell /usr/sbin/nologin ffweb
mkdir -p "$PREFIX" "$VAR/backups"
rsync -a --delete --exclude '.git' --exclude 'venv' --exclude '__pycache__' --exclude 'docs/images' "$REPO/" "$PREFIX/"
chown -R root:root "$PREFIX"
chown ffweb:ffweb "$VAR" "$VAR/backups"; chmod 0751 "$VAR"; chmod 0700 "$VAR/backups"   # 0751: dnsmasq must reach dhcp-hosts
touch "$VAR/dhcp-hosts"; chown root:root "$VAR/dhcp-hosts"; chmod 0644 "$VAR/dhcp-hosts"
chown root:ffweb "$CONF"; chmod 0640 "$CONF"
python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install -q --upgrade pip
"$PREFIX/venv/bin/pip" install -q -r "$PREFIX/backend/requirements.txt"
for t in ff-recover ff-reset-password ff-backup ff-restore ff-status ff-cutover ff-confirm-network; do
  ln -sf "$PREFIX/scripts/$t" "/usr/local/sbin/$t"; chmod 0755 "$PREFIX/scripts/$t"
done
ln -sf "$PREFIX/installer/configure-network.sh" /usr/local/sbin/ff-configure-network

# ------------------------------------------------------------------ kernel
step "5/10  Kernel settings (forwarding, no ICMP redirects)"
install -m 0644 "$PREFIX/network/sysctl/90-family-firewall.conf" /etc/sysctl.d/90-family-firewall.conf
modprobe nf_conntrack 2>/dev/null || true
sysctl -q --system || true
[[ "$FF_MODE" == "single" ]] && sysctl -q -w "net.ipv4.conf.${FF_LAN_IF}.send_redirects=0" || true
for IFX in "$FF_LAN_IF" $( [[ "$FF_MODE" == "gateway" ]] && echo "$FF_WAN_IF" ); do
  tc qdisc replace dev "$IFX" root fq_codel 2>/dev/null || true   # low latency under load
done

# ------------------------------------------------------------------ AdGuard Home
step "6/10  AdGuard Home (DNS filtering)"
if [[ ! -x /opt/AdGuardHome/AdGuardHome ]]; then
  TMP=$(mktemp -d)
  # Pinned to the version this project was tested with (FF_ADGUARD_VERSION=latest to follow upstream)
  AGV=${FF_ADGUARD_VERSION:-v1.0.2}
  if [[ "$AGV" == latest ]]; then BASE=https://github.com/AdguardTeam/AdGuardHome/releases/latest/download
  else BASE=https://github.com/AdguardTeam/AdGuardHome/releases/download/$AGV; fi
  info "AdGuard Home $AGV"
  curl -fsSL -o "$TMP/agh.tar.gz" "$BASE/AdGuardHome_linux_arm64.tar.gz" || die "Download of AdGuard Home failed"
  curl -fsSL -o "$TMP/checksums.txt" "$BASE/checksums.txt" || die "Download of AdGuard Home checksums failed"
  WANT=$(awk '/AdGuardHome_linux_arm64.tar.gz/{print $1}' "$TMP/checksums.txt")
  GOT=$(sha256sum "$TMP/agh.tar.gz" | awk '{print $1}')
  [[ -n "$WANT" && "$WANT" == "$GOT" ]] || die "AdGuard Home checksum mismatch (expected $WANT, got $GOT)"
  info "Checksum verified"
  tar -xzf "$TMP/agh.tar.gz" -C /opt
  rm -rf "$TMP"
  /opt/AdGuardHome/AdGuardHome -s install
else
  info "AdGuard Home already installed"
fi
systemctl enable --now AdGuardHome
"$PREFIX/venv/bin/python" "$PREFIX/scripts/ff_adguard_setup.py" --config "$CONF"

# ------------------------------------------------------------------ DHCP config (not started)
step "7/10  DHCP server configuration (stays OFF until ff-cutover)"
NETMASK=$(python3 -c "import ipaddress; print(ipaddress.ip_network('$FF_LAN_CIDR', strict=False).netmask)")
if [[ "$FF_MODE" == "single" ]]; then
  DIRECT="dhcp-option=tag:direct,option:router,$FF_UPSTREAM_GW\ndhcp-option=tag:direct,option:dns-server,$FF_UPSTREAM_GW"
else
  DIRECT="# (not available in gateway mode)"
fi
sed -e "s|@LAN_IF@|$FF_LAN_IF|g" -e "s|@DHCP_START@|$FF_DHCP_START|g" -e "s|@DHCP_END@|$FF_DHCP_END|g" \
    -e "s|@NETMASK@|$NETMASK|g" -e "s|@DHCP_LEASE@|${FF_DHCP_LEASE:-12h}|g" -e "s|@PI_IP@|$FF_PI_IP|g" \
    -e "s|@DOMAIN@|${FF_DOMAIN:-home.lan}|g" -e "s|@DIRECT_OPTIONS@|$DIRECT|" "$PREFIX/network/dnsmasq/family-firewall.conf.template" \
    > /etc/dnsmasq.d/family-firewall.conf
# Debian's dnsmasq service already reads /etc/dnsmasq.d (CONFIG_DIR in /etc/default/dnsmasq)
grep -qE '^\s*CONFIG_DIR=' /etc/default/dnsmasq 2>/dev/null || echo "CONFIG_DIR=/etc/dnsmasq.d,.dpkg-dist,.dpkg-old,.dpkg-new" >> /etc/default/dnsmasq
dnsmasq --test --conf-file=/etc/dnsmasq.d/family-firewall.conf >/dev/null 2>&1 && info "dnsmasq config OK" || die "dnsmasq config test failed"

# ------------------------------------------------------------------ web
step "8/10  Dashboard (Caddy HTTPS proxy)"
TEMPLATE=Caddyfile.https.template; [[ "${FF_HTTPS:-1}" == "0" ]] && TEMPLATE=Caddyfile.http.template
[[ -f /etc/caddy/Caddyfile && ! -f /etc/caddy/Caddyfile.before-ff ]] && cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.before-ff
sed "s|@PI_IP@|$FF_PI_IP|g" "$PREFIX/network/caddy/$TEMPLATE" > /etc/caddy/Caddyfile
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 || die "Caddyfile is invalid"

# ------------------------------------------------------------------ services
step "9/10  Services"
install -m 0644 "$PREFIX"/services/systemd/ff-policyd.service "$PREFIX"/services/systemd/ff-web.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now ff-policyd
sleep 2
systemctl is-active --quiet ff-policyd || die "ff-policyd did not start: journalctl -u ff-policyd"
systemctl enable --now ff-web
systemctl enable caddy && systemctl restart caddy || info "Caddy will bind to $FF_PI_IP after the IP change (ff-cutover)"
if [[ "$KIOSK" == "yes" ]]; then
  id ffkiosk >/dev/null 2>&1 || useradd --system --create-home --shell /usr/sbin/nologin -G video,render,input,tty ffkiosk
  BROWSER=$(command -v chromium || command -v chromium-browser)
  cat > /usr/local/bin/ff-kiosk-browser <<EOF
#!/bin/sh
exec $BROWSER --kiosk --noerrdialogs --disable-infobars --no-first-run --incognito --password-store=basic \\
  --disable-translate --disable-features=Translate,MediaRouter --check-for-update-interval=31536000 --ozone-platform=wayland "\$1"
EOF
  chmod 0755 /usr/local/bin/ff-kiosk-browser
  install -m 0644 "$PREFIX"/services/systemd/ff-kiosk.service "$PREFIX"/services/systemd/ff-kiosk-tty.service /etc/systemd/system/
  systemctl daemon-reload
  systemctl disable getty@tty1.service 2>/dev/null || true
  systemctl enable ff-kiosk.service
  systemctl restart ff-kiosk.service || info "The screen starts after the next reboot"
fi

# ------------------------------------------------------------------ done
step "10/10  Check"
for s in ff-policyd ff-web AdGuardHome; do
  systemctl is-active --quiet "$s" && printf "    ${G}running${N}  %s\n" "$s" || printf "    ${R}stopped${N}  %s\n" "$s"
done
curl -fsS -m 5 http://127.0.0.1:8080/login >/dev/null && info "Dashboard answers locally" || info "Dashboard not answering yet: journalctl -u ff-web"
nft list table inet ff >/dev/null 2>&1 && info "Firewall table loaded" || info "Firewall table NOT loaded: journalctl -u ff-policyd"

cat <<EOF

${G}${B}Phase 1 complete.${N} Your network has not been changed yet.

  Next: sudo ff-cutover
        It gives the Pi its static address ($FF_PI_IP), turns on DHCP and walks you
        through the router changes (${FF_MODE} mode). Keep a keyboard and screen handy.

  Then open https://$FF_PI_IP and sign in with:  admin / Firewall
  (you will be asked to change it).

  Install log: $LOG
EOF
