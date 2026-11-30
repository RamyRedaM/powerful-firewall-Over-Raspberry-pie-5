# What it can and cannot do

This firewall controls **network access**. It cannot see inside encrypted traffic and it cannot control what runs on a device. Every rule in the dashboard shows its enforcement method so you know what you are getting.

## Feasibility matrix

| Capability | Level | Method | Main gaps |
|---|---|---|---|
| Pause / schedule a device's internet (IPv4) | **Full** in gateway mode, **strong** in single-port mode | Firewall drops by IP and MAC, both directions, including open connections | Single-port: a manually set gateway bypasses the Pi |
| IPv6 | **Full** (by design, IPv6 is not routed) | Firewall drops all forwarded IPv6; installer guides you to turn IPv6 off on the router | Single-port: if the router keeps advertising IPv6, devices can use it directly. The dashboard alerts on this |
| Per-device identity | **Good** | MAC address + DHCP reservation + admin confirmation | Private/random MACs change per network or over time; MACs can be spoofed. MAC is identification, not authentication |
| Content categories | **Partial** | DNS (domain names) via AdGuard service groups, parental-control and Safe Browsing lookups | Cannot see page contents; new domains, shared hosting and embedded media slip through. Adult and malware lookups need internet |
| Safe Search / YouTube restricted mode | **Good** | DNS rewrite to the providers' safe endpoints | Only for those providers; not for apps that pin their own DNS |
| App / service blocking | **Partial** | AdGuard's maintained service lists + optional ports | Apps use many domains and CDNs; cached IPs keep working for a while; blocking one service may affect related ones (e.g. Meta apps). The app still opens on the device |
| Port / protocol blocks | **Limited** | nftables per device | Only default ports; never proof that an app is blocked |
| Encrypted DNS bypass (DoH, DoT, DoQ) | **Mostly closed** | Plain DNS redirected to the Pi; port 853 blocked; known DoH resolvers on the HaGeZi bypass list | Unknown or self-hosted DoH servers on port 443 |
| VPNs, proxies, Tor, iCloud Private Relay | **Limited** | Known endpoints blocked by list; standard VPN ports (profile) | VPNs on port 443 or new endpoints are not reliably detectable |
| Traffic statistics | **Accurate for routed traffic** | Per-device nftables byte counters | LAN-to-LAN traffic is not routed through the Pi and is not counted |
| Top domains | **Approximate** | DNS lookups | Lookups, not bytes; cached answers are not repeated |
| Devices on mobile data, another Wi-Fi, a neighbour's network | **None** | Not in the path | Use the device's own parental controls (Screen Time, Family Link) |

## What is deliberately not done

- **No HTTPS interception.** Installing a fake root certificate on family devices breaks apps, banking and certificate pinning, and creates a serious security and privacy risk. Not offered.
- **No packet payload capture.** Only counters and DNS names are recorded.
- **No "violence" or "drugs" categories.** No reliable, free DNS category source exists; offering them would overpromise. Add your own lists as custom categories.

## Practical advice

- Combine with device-level controls (Apple Screen Time, Google Family Link, console family settings) for the strongest result.
- For children's devices, turn off private Wi-Fi addresses for your home network so identity is stable.
- Use gateway mode if someone in the house may try to bypass it.
