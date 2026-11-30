# Network topology and cutover

## Why the Pi must be the gateway

A device on Wi-Fi sends internet traffic to its **default gateway**. If that is still the ISP router, the traffic never touches the Pi and no rule on the Pi can stop it. So every managed device must use the Pi as gateway (single-port mode) or the Pi must physically sit in the path (gateway mode).

## Single-port mode ("router on a stick")

![Single-port](images/topology-single.svg)

| Item | Example value |
|---|---|
| ISP router | 192.168.1.1, **DHCP off**, **IPv6 off on LAN**, Wi-Fi on |
| Pi | 192.168.1.53/24, gateway 192.168.1.1, DNS 127.0.0.1 |
| DHCP pool (Pi) | 192.168.1.100 to 192.168.1.220 |
| Devices | gateway 192.168.1.53, DNS 192.168.1.53 |

How traffic flows: device > Pi (filter, count, NAT) > ISP router > internet. Replies come back to the Pi because it rewrites the source address (masquerade), so the Pi sees both directions and can count and cut connections.

Settings applied by the installer:
- `net.ipv4.ip_forward=1`
- `send_redirects=0`: otherwise Linux tells devices "use 192.168.1.1 directly", which would bypass the Pi.

**Limits of single-port mode**
- A device with a manually typed gateway (192.168.1.1) bypasses the Pi. Mitigations: many routers can restrict internet access to listed MAC addresses or block specific devices; use gateway mode for older children who might try this.
- The router keeps routing IPv6 if it advertises it. **Turn IPv6 off on the router's LAN.** The dashboard raises an alert if the Pi sees a global IPv6 address on the LAN.
- Bandwidth: each packet crosses the Pi's single Gigabit port twice (in and out). Because the port is full duplex, download alone or upload alone still reaches line speed, but **download + upload combined** is limited to about 940 Mbit/s. See [performance.md](performance.md).
- ISP IPTV boxes that need the router's own DHCP/DNS: mark them **Send directly to the router** on their device page (single-port mode only).
- Devices talking to each other inside the house (casting, file sharing) go through the router's switch/Wi-Fi directly and are not filtered or counted. That is usually what you want.

## Gateway mode

![Gateway](images/topology-gateway.svg)

| Item | Example value |
|---|---|
| Pi WAN (`eth1`, USB 3 adapter) | DHCP from the modem / ISP router |
| Pi LAN (`eth0`, built-in) | 192.168.1.53/24, no gateway |
| Wi-Fi router | Access Point / bridge mode, DHCP off, its own Wi-Fi on |
| Devices | gateway 192.168.1.53, DNS 192.168.1.53 |

**If your ISP router is also your modem (common with fibre in the UAE):** keep it as the internet side, change its LAN subnet to something else (for example 192.168.100.1/24) so it does not clash with 192.168.1.0/24, and switch **its Wi-Fi off**. Your other router (in AP mode) or a separate access point provides Wi-Fi behind the Pi. The result is double NAT, which is fine for browsing, streaming and most games; console NAT type may show "moderate".

**If your ISP gives you an Ethernet handoff from an ONT with PPPoE:** configure PPPoE on the Pi's WAN with NetworkManager (`nmcli con add type pppoe ...`) and set `FF_WAN_IF` to the PPP interface (`ppp0`). This is not automated by the installer.

## Router features required

| Feature | Single-port | Gateway |
|---|---|---|
| Turn DHCP server off | Required | Required on the AP |
| Turn IPv6 off on LAN | Required | Recommended on the ISP router |
| Access Point / bridge mode | Not needed | Required (or use a separate AP) |
| Change LAN subnet | Not needed | Needed if the ISP router stays in front |
| VLANs | Not needed | Not needed |

A managed switch with VLANs is a valid third design (client VLANs routed only through the Pi) but is not automated here.

## Transparent bridge

Not supported. A Pi 5 with one port cannot bridge, and with two ports a bridge in front of a Wi-Fi router would still not see Wi-Fi traffic unless the Wi-Fi is behind the bridge, which is gateway mode with extra complexity.

## Cutover procedure (what `ff-cutover` does)

1. `ff-cutover ip`: backs up `/etc/NetworkManager/system-connections`, schedules an automatic rollback in 5 minutes (`ff-net-rollback`), then applies the static address in a detached job so an SSH disconnect cannot interrupt it. Restarts Caddy so the dashboard binds to the new address.
2. `ff-confirm-network`: cancels the rollback.
3. Router changes (manual).
4. `ff-cutover dhcp`: enables dnsmasq.
5. `ff-cutover undo-dhcp`: disables it again.

If you cannot reconnect after step 1, wait 5 minutes; the old settings return. If that also fails, connect a keyboard and screen to the Pi.
