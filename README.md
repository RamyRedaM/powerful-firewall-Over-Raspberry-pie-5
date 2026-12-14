# Pi 5 Family Firewall

A family network firewall for the **Raspberry Pi 5 (8 GB) with an SSD**. It sits in the path of every device in your home and lets you, from a web dashboard:

- see every device on the network, who it belongs to, and how much it uses
- pause the internet for any device right now, or on a schedule (bedtime, homework time, school nights)
- block apps and services (TikTok, Roblox, YouTube, Steam and more) per device or per group
- filter content categories (adult, gambling, social media, games, streaming, dating) and force Safe Search
- watch live and historical traffic, DNS statistics, alerts and reports

A small screen attached to the Pi shows a live health board (internet status, bandwidth, devices online, blocked lookups, CPU and temperature). The full dashboard is only available when you sign in from a browser on your home network.

![Overview dashboard](docs/images/02-overview.png)

> Screenshots in this README come from the built-in demo mode (simulated household data). Your dashboard shows your real devices.

---

## Contents

1. [How it works](#1-how-it-works)
2. [What you need](#2-what-you-need)
3. [Step-by-step installation](#3-step-by-step-installation)
4. [First sign-in and setup in the dashboard](#4-first-sign-in-and-setup-in-the-dashboard)
5. [Dashboard tour](#5-dashboard-tour)
6. [The Pi screen](#6-the-pi-screen)
7. [Everyday tasks](#7-everyday-tasks)
8. [What it can and cannot do](#8-what-it-can-and-cannot-do)
9. [Recovery and troubleshooting](#9-recovery-and-troubleshooting)
10. [Try it on a PC without a Pi (demo mode)](#10-try-it-on-a-pc-without-a-pi-demo-mode)
11. [Tests](#11-tests)
12. [Upgrade, backup, uninstall](#12-upgrade-backup-uninstall)
13. [Repository layout](#13-repository-layout)

---

## 1. How it works

### Detailed schematic

![Detailed schematic: wiring, IP plan, services and traffic path](docs/images/schematic.svg)

What the schematic shows:
- **Wiring:** fibre ONT to the ISP router's WAN port; one Cat6 cable from router LAN 1 to the Pi's `eth0`; IPTV boxes wired to LAN 2 and 3; everything else on Wi-Fi. The Pi has the 27 W USB-C supply, the NVMe SSD on the M.2 HAT+, and the screen on micro-HDMI. The USB 3 port is only used in gateway mode.
- **Addresses:** router 192.168.1.1, Pi 192.168.1.53, reservations .20 to .99, DHCP pool .100 to .220.
- **Inside the Pi:** which service listens on which port, and which one is allowed to change the firewall.
- **Traffic path (numbered):** DHCP from the Pi, DNS checked by AdGuard Home, data filtered and counted by nftables, then NAT back through the router to the internet.

A Pi plugged into a spare port on your Wi-Fi router does **not** see your phones' traffic by itself: they talk to the router directly. So the Pi must become the device's **gateway**. Two topologies are supported:

### Single-port mode (default, works with what you have)

![Single-port topology](docs/images/topology-single.svg)

The Pi keeps one cable to your router and gets the static IP **192.168.1.53**. You turn **off** the router's DHCP server and the Pi hands out addresses instead, telling every device "your gateway and DNS server is 192.168.1.53". All internet traffic then flows through the Pi, where it is filtered, counted and passed on to the router.

- No new hardware. Your router stays as it is (only DHCP and IPv6 switched off).
- Limitation: someone who types a manual gateway (192.168.1.1) into their device's Wi-Fi settings can bypass it. Fine for most families with younger children; use gateway mode for tech-savvy teenagers.
- Speed: download or upload alone runs at full line speed. Because traffic crosses the Pi's single port twice, **download + upload combined** is capped at about 940 Mbit/s, which only shows on a 1 Gbit/s plan when both directions are saturated at once. Measured with 12 devices in [docs/performance.md](docs/performance.md).

### Gateway mode (strongest)

![Gateway topology](docs/images/topology-gateway.svg)

The Pi sits between the internet and your Wi-Fi with a second Ethernet port (a USB 3 adapter). The Wi-Fi router runs in Access Point mode. There is no path around the Pi. This needs a USB 3 Gigabit adapter (about USD 15 to 25) and a router that supports Access Point / bridge mode, or a separate access point.

### Software

![Architecture](docs/images/architecture.svg)

| Component | Role | Why this one |
|---|---|---|
| Raspberry Pi OS Lite 64-bit | Base OS, booted from the SSD | Official, supported, minimal |
| **nftables** | Firewall, NAT, DNS redirect, per-device counters | Kernel standard, atomic rule swaps |
| **ff-policyd** (this repo) | The only root component. Validates and applies rules | Keeps the web app unprivileged |
| **dnsmasq** | DHCP server and address reservations | Mature, tiny, reloads reservations live |
| **AdGuard Home** | DNS filtering, per-device app and category blocking, Safe Search, query log | Maintained service lists and per-client settings with an API |
| **ff-web** (FastAPI, this repo) | Dashboard, API, policy engine, scheduler, statistics | One place for every decision |
| **Caddy** | HTTPS for the dashboard, LAN address only | Automatic local certificate |
| SQLite | Devices, rules, schedules, traffic history | Single appliance, zero maintenance |
| cage + Chromium | Full-screen kiosk on the Pi's display | Lightweight Wayland kiosk |

More detail: [docs/architecture.md](docs/architecture.md), [docs/network-topology.md](docs/network-topology.md), [docs/security-model.md](docs/security-model.md).

### Will it slow the internet down?

No, not for a typical household. With 12 devices (3 laptops, 3 iPads, 4 phones, 2 IPTV boxes) all downloading at once, speed through the Pi was the same as without it, idle response time rose by about 0.03 ms, and two 4K IPTV streams had 0% packet loss. The only limit: in single-port mode, download plus upload *at the same time* tops out near 940 Mbit/s, which only shows on a 1 Gbit/s plan. Full results: [docs/performance.md](docs/performance.md).

---

## 2. What you need

**Hardware**
- Raspberry Pi 5, 8 GB, with **active cooler** (the official one is fine)
- **Official 27 W USB-C power supply** (weaker supplies cause under-voltage and throttling)
- 128 GB SSD: NVMe on an M.2 HAT (best) or a USB 3 SSD enclosure
- Ethernet cable to your router
- Optional, gateway mode: USB 3 Gigabit Ethernet adapter with a Realtek RTL8153 / RTL8156B or ASIX AX88179 chip, plugged into a **blue** USB 3 port
- Optional: a small display for the Pi screen. See [section 6](#6-the-pi-screen) about "USB screens".

**Access**
- Your router's admin page and password (you will switch its DHCP off)
- A computer to SSH from, and for the first setup ideally a keyboard and HDMI screen on the Pi as a backup

**Important:** this Pi runs its own DNS server on port 53. Do not install it on a Pi that already runs Pi-hole or another DNS server. Use a fresh SSD (you can keep the old one as a spare).

Full shopping notes and compatibility: [docs/hardware.md](docs/hardware.md).

---

## 3. Step-by-step installation

The install has two phases. **Phase 1 changes nothing on your network** and can be done any time. **Phase 2 (cutover)** switches your home over and takes about 15 minutes. Plan it for a quiet moment.

### Step 1. Write Raspberry Pi OS to the SSD

1. On your computer, install **Raspberry Pi Imager** from raspberrypi.com/software.
2. Connect the SSD to your computer (USB enclosure or an M.2 to USB adapter).
3. In Imager choose:
   - Device: **Raspberry Pi 5**
   - OS: **Raspberry Pi OS (other) > Raspberry Pi OS Lite (64-bit)**
   - Storage: your SSD
4. Click **Next > Edit settings** and set:
   - Hostname: `firewall`
   - Username and a strong password (this is your Linux login, separate from the dashboard)
   - **Do not configure wireless LAN** (the firewall uses Ethernet)
   - Locale: your timezone, for example `Asia/Dubai`
   - Services tab: **Enable SSH**, preferably "Allow public-key authentication only" with your key
5. Write the card, put the SSD in the Pi, connect Ethernet to the router, power on.

> Booting from NVMe: current Pi 5 firmware boots NVMe automatically. If it does not, boot once from a microSD with Raspberry Pi OS and run `sudo rpi-eeprom-config --edit`, set `BOOT_ORDER=0xf416`, reboot.

### Step 2. Connect and update

Find the Pi's current address in your router's device list (or try `firewall.local`), then from your computer:

```bash
ssh youruser@firewall.local
sudo apt update && sudo apt full-upgrade -y
sudo reboot
```

### Step 3. Get the code

```bash
sudo apt install -y git
git clone https://github.com/RamyRedaM/powerful-firewall-Over-Raspberry-pie-5.git pi5-family-firewall
cd pi5-family-firewall
```

### Step 4. Run the preflight check (read-only)

```bash
sudo ./installer/preflight.sh
```

It reports your Pi model, OS, SSD, temperature, throttling, Ethernet ports and drivers, current gateway, IPv6, whether ports 53 and 67 are free, and internet access. Example:

```text
System
  Model:      Raspberry Pi 5 Model B Rev 1.0
  OK    Raspberry Pi 5 detected
  OK    64-bit OS
  OK    No under-voltage or throttling (0x0)
Storage
  OK    Booting from NVMe SSD
Network interfaces
  eth0     up       1000 Mb/s  driver=macb  ...
  CHECK 1 Ethernet port: single-port mode only. Add a USB 3 Gigabit adapter ... for gateway mode
Routing and DNS
  Default route: default via 192.168.1.1 dev eth0 ...
  CHECK Global IPv6 present ... you must turn IPv6 off on the router ...
Summary
  0 problem(s), 2 item(s) to check.
```

Fix anything marked FAIL before continuing.

### Step 5. Install (phase 1, safe)

```bash
sudo ./installer/install.sh
```

The installer asks a few questions. Press Enter to accept the defaults shown in brackets:

```text
==> 2/10  Configuration
    Topology (single/gateway) [single]:
    LAN interface [eth0]:
    Static IP for the Pi [192.168.1.53]:
    LAN subnet [192.168.1.0/24]:
    Existing ISP router IP (single mode) [192.168.1.1]:
    DHCP pool start [192.168.1.100]:
    DHCP pool end [192.168.1.220]:
    Timezone for schedules [Asia/Dubai]:
    If rules fail to load at boot: closed (kids offline) or open (house online) [closed]:
```

It then installs the packages, AdGuard Home v1.0.2 (the tested version, download verified against the official checksum), the firewall daemon, the dashboard and the Pi screen, and ends with:

```text
Phase 1 complete. Your network has not been changed yet.
  Next: sudo ff-cutover
```

Your answers are stored in `/etc/family-firewall/firewall.env` ([example](config/firewall.env.example)).

> **About the fail mode.** *Closed* means if the saved rules cannot be loaded at boot, managed devices get no internet until you fix it (children cannot get around a broken firewall, but the house is offline). *Open* keeps the internet up without restrictions. You can change it later in `firewall.env`.

### Step 6. Cutover (phase 2, changes your network)

Show the checklist and status at any time with:

```bash
sudo ff-cutover
```

**Single-port mode**

1. **Give the Pi its static address**
   ```bash
   sudo ff-cutover ip
   ```
   Type `YES`. Your SSH session drops. Reconnect to the new address and confirm within 5 minutes, otherwise the old settings come back by themselves:
   ```bash
   ssh youruser@192.168.1.53
   sudo ff-confirm-network
   ```
2. **On your router's admin page** (often http://192.168.1.1):
   - Make sure nothing else uses 192.168.1.53 (exclude it from the router's DHCP pool or reserve it for the Pi).
   - Turn **off** the **DHCP server**.
   - Turn **off IPv6 on the LAN** (may be called "IPv6", "LAN IPv6", "Router Advertisement" or "DHCPv6"). This closes the IPv6 bypass. The dashboard warns you if IPv6 is still active.
   - Save.
3. **Turn on the Pi's DHCP server**
   ```bash
   sudo ff-cutover dhcp
   ```
4. **Reconnect devices.** Turn Wi-Fi off and on on each phone, tablet and laptop (TVs and consoles: restart them, or wait for their lease to renew). They now receive gateway and DNS 192.168.1.53 and appear on the Devices page.

**Gateway mode**

1. Put the Wi-Fi router in **Access Point / bridge mode** with DHCP off. If your ISP router is also the modem, keep it as the internet side, change its LAN to a different subnet (for example 192.168.100.0/24) and switch its Wi-Fi off.
2. `sudo ff-cutover ip`, reconnect to 192.168.1.53, `sudo ff-confirm-network`
3. Cables: modem or ISP router to the **USB adapter** (WAN). Pi's **built-in port** (LAN) to the access point.
4. `sudo ff-cutover dhcp`, then reconnect devices.

**Undo:** turn the router's DHCP back on and run `sudo ff-cutover undo-dhcp`. Full details: [docs/network-topology.md](docs/network-topology.md).

### Step 7. Check

```bash
sudo ff-status
```

```text
ff-policyd     active
ff-web         active
AdGuardHome    active
dnsmasq        active
caddy          active
ff-kiosk       active

Firewall table: loaded
IPv4 forward:   1
DHCP leases:    14
```

---

## 4. First sign-in and setup in the dashboard

### 4.1 Open the dashboard

On a phone or computer **connected to your home Wi-Fi**, open:

**https://192.168.1.53**

The first time, the browser warns that the certificate is not trusted. That is expected: the Pi made its own certificate. Choose *Advanced > Continue* (Chrome/Edge) or *Show details > visit this website* (Safari). To remove the warning for good, install the Pi's certificate on your devices ([docs/security-model.md](docs/security-model.md#https-certificate)).

![Sign in](docs/images/01-login.png)

Sign in with:

| Username | Password |
|---|---|
| `admin` | `Firewall` |

### 4.2 Change the password (do this first)

Until you change it, every page shows a banner, the dashboard takes you to **Settings** after sign-in, and **nothing else can be saved** (the default password is published in this README). Pick at least 10 characters with three of: lowercase, uppercase, digits, symbols. You can also turn on **two-step sign-in** (authenticator app) on the same page.

![Settings](docs/images/12-settings.png)

### 4.3 Protect your own devices

Open **Devices**, click your own phone and laptop, tick **Protected admin device** and save. Protected devices can never be paused or filtered, so you cannot lock yourself out. Emergency lockdown requires at least one.

### 4.4 Name devices, add people, set groups

1. **People & groups**: add each family member. Built-in groups are *Children, Adults, Guests, IoT*.
2. For each device: friendly name, type, person and group. The table at the bottom of *People & groups* lets you assign many devices quickly.

![People and groups](docs/images/14-people-groups.png)

### 4.5 Reserve addresses and handle private MACs

On each device page click **Reserve an address** so the device always gets the same IP. Phones use **private (randomized) Wi-Fi addresses** by default; the dashboard marks them. For your children's devices, turn off *Private Wi-Fi address* (iPhone: Settings > Wi-Fi > (i) > Private Wi-Fi Address: Off; Android: Wi-Fi > network > Privacy > Use device MAC) so the device keeps one identity. If a device shows up twice after its address changed, use **Merge** on its page.

![Device detail](docs/images/04-device-detail.png)

The **Effective policy** panel explains exactly what applies to the device right now and why, the next scheduled change, and the enforcement status: *Configured*, then *Applied*, then **Verify now** checks the live firewall and DNS filter actually hold the rule.

### 4.6 Decide what happens with unknown devices

**Settings > Rules and protection > New devices that nobody has confirmed**: *Allow internet, alert me* (default) or *Block internet until I confirm them*.

---

## 5. Dashboard tour

### Overview
Status band (internet, live bandwidth, data used today, DNS blocks, restricted devices), the **household board** with every person's devices and their live state, upcoming schedule changes, alerts and Pi health. Tap **Pause** on any tile.

### Devices
Search, filter (online, restricted, unconfirmed) and sort every device. Export to CSV.

![Devices](docs/images/03-devices.png)

### Internet access
Quick pause per device, active pauses and exceptions with countdown, recurring internet rules, and **Emergency lockdown** (everything offline except protected admin devices).

![Internet access](docs/images/05-internet-access.png)

Pausing asks how long (15 minutes to 4 hours, or until a time) and confirms when it ends:

![Pause dialog](docs/images/16-pause-dialog.png)

### App / service control
Each service profile shows **how it is enforced** (DNS service list, ports), a **confidence level** and known **side effects**. Profiles are editable, and you can add your own.

![App control](docs/images/06-app-control.png)

Creating a rule: pick device or group, what to block, when (always or a schedule), priority and an optional end date.

![Rule editor](docs/images/15-rule-editor.png)

### Content filtering
Category rules, the method and source behind each category, Safe Search, custom categories and per-device or per-group allow and block lists (for example, always allow `khanacademy.org` for Children).

![Content filtering](docs/images/07-content-filtering.png)

### Schedules
Weekly windows shown as a 7 x 24 grid. Overnight windows (21:00 to 07:00), several windows per day, start and end dates, and holidays.

![Schedules](docs/images/08-schedules.png)

### Traffic analytics
Totals for today, 7 and 30 days, usage over time, live bandwidth, per-device usage and share, busy hours heatmap, top requested and blocked domains.

![Traffic](docs/images/09-traffic.png)

### Alerts & events, Reports, System health

| | |
|---|---|
| ![Alerts](docs/images/10-alerts.png) | ![Reports](docs/images/11-reports.png) |

Alerts cover new or unknown devices, address conflicts, internet down/up, DNS or DHCP down, firewall apply failures, scheduler problems, low disk, high temperature and IPv6 bypass risk. The admin activity log records every change with who, when, from where, old and new values. Reports export to CSV and JSON.

![System health](docs/images/13-system-health.png)

### Works on phones

![Mobile](docs/images/17-mobile-overview.png)

---

## 6. The Pi screen

The installer sets up a full-screen health board on the Pi's display (no sign-in, read-only, served only to the Pi itself). It shows internet status and uptime, live download and upload, devices online, devices paused, blocked lookups, data used today, CPU, temperature, SSD and RAM, and the state of the firewall, DNS filter and DHCP.

| 1024 x 600 | 800 x 480 |
|---|---|
| ![Kiosk 1024x600](docs/images/18-kiosk-1024x600.png) | ![Kiosk 800x480](docs/images/18-kiosk-800x480.png) |

**About "USB screens":** most small Pi displays sold as "USB screens" use **micro-HDMI for the picture** and USB only for power and touch. Those work: connect the micro-HDMI cable to the Pi's HDMI0 port. Displays that take the picture over USB (DisplayLink) or USB-C DisplayPort are **not supported** by the Pi 5. Tiny SPI screens work with the text version (`ff-kiosk-tty`). Setup, resolution and rotation: [docs/kiosk-screen.md](docs/kiosk-screen.md).

Paused device names are hidden on the screen by default (privacy); turn them on in **Settings**.

---

## 7. Everyday tasks

| I want to... | Do this |
|---|---|
| Stop a device's internet for dinner | Overview > tile > **Pause** > 45 min |
| Give one more hour tonight | Device page > **Allow for a while** > 1 h |
| Bedtime every night | Schedules > New schedule "Bedtime" (Sun to Thu 21:00 to 07:00) > Internet access > New internet rule > group Children, Block internet, When: Bedtime |
| No games on school nights | App / service control > New app rule > Block Roblox, Fortnite, PlayStation... > When: a Mon to Thu schedule |
| Block adult content for everyone | Content filtering > New content rule > Whole network > Adult content, Malware, Gambling |
| Unblock a school site | Content filtering > Add domain > Always allow > group Children |
| Take everything offline now | Internet access > **Turn lockdown on** |
| Add a viewer account for your partner | Settings > Users > Add user (viewer or admin) |
| ISP TV box stops working after cutover | Devices > the TV box > tick **Send directly to the router** > Save, then restart the box |

Rules are evaluated in this order: **protected admin device** > **emergency lockdown** > **device** rules > **group** rules > **whole network** rules > unknown-device default. Inside one level, a temporary pause or exception beats a rule; among rules, higher priority wins and at equal priority **block beats allow**.

---

## 8. What it can and cannot do

Read [docs/limitations.md](docs/limitations.md). Short version:

| Feature | Enforcement | How |
|---|---|---|
| Pause / schedule a device's whole internet | **Full** (gateway mode), **strong** (single-port) | Firewall drops the device's IPv4 traffic by IP and MAC; IPv6 forwarding is dropped |
| Content categories | **Partial** | DNS: domain names only, not page contents |
| App / service blocking | **Partial** | DNS service lists + some ports. The app still opens; it cannot reach its servers. Shown with a confidence level |
| Encrypted DNS bypass | **Mostly closed** | Plain DNS redirected to the Pi, DoT/DoQ (port 853) blocked, known DoH resolvers on a block list |
| VPNs, proxies, iCloud Private Relay | **Limited** | Known endpoints blocked by list and standard VPN ports; VPNs on port 443 cannot be reliably detected |
| Devices on mobile data or another network | **None** | Not passing through the Pi |
| Per-device identity | **Good with reservations** | MAC + DHCP reservation + your confirmation; private MACs flagged |

The firewall does **not** decrypt HTTPS and does not capture page contents.

---

## 9. Recovery and troubleshooting

**The internet is down for everyone and the dashboard does not open.** On the Pi (keyboard + screen, or SSH to 192.168.1.53):

```bash
sudo ff-recover open      # base rules, internet for everyone, no restrictions
sudo ff-status
```

**Locked out of the dashboard / forgot the password:**

```bash
sudo ff-reset-password    # admin back to "Firewall", two-step sign-in removed
```

**The Pi is dead and nobody has internet:** on the router, turn DHCP back on. Devices get the router as gateway again within minutes (or after reconnecting Wi-Fi).

More: [docs/recovery.md](docs/recovery.md), [docs/operations.md](docs/operations.md).

---

## 10. Try it on a PC without a Pi (demo mode)

Runs the real dashboard, policy engine and scheduler with simulated devices and traffic. Nothing touches your network.

```bash
git clone https://github.com/RamyRedaM/powerful-firewall-Over-Raspberry-pie-5.git && cd powerful-firewall-Over-Raspberry-pie-5
python3 -m venv .venv && . .venv/bin/activate
pip install -r backend/requirements.txt
FF_DEMO=1 FF_DB=/tmp/ff-demo.db FF_CONFIG=/nonexistent python -m backend.app.main
```

Open http://127.0.0.1:8080 and sign in with `admin` / `Firewall`. The Pi screen is at http://127.0.0.1:8080/kiosk.

---

## 11. Tests

```bash
pip install -r requirements-dev.txt
python -m pytest                                     # 81 tests: units, API security, every API route
sudo python3 tests/netns/enforcement_test.py         # real-kernel enforcement test (Linux, root)
sudo python3 tests/netns/performance_test.py         # speed / latency / IPTV / DNS with 12 simulated devices
python tests/ui/ui_audit.py http://127.0.0.1:8080    # browser sweep of every page and dialog (demo mode)
```

**Full system audit:** [docs/AUDIT.md](docs/AUDIT.md). It found 9 problems, all fixed; the most important were an installer stop with the current AdGuard Home (1.0) and the default password being usable for changes.

The enforcement test builds a miniature home network out of Linux network namespaces and runs the real policy daemon: it checks that blocked devices really lose internet, other devices do not, DNS is redirected to the Pi, DNS-over-TLS is refused, ports are blocked per device, lockdown spares admin devices, rules survive a restart, invalid updates leave the previous rules in force, fail-closed works, and unprivileged users cannot talk to the daemon. Latest results: [docs/testing.md](docs/testing.md).

---

## 12. Upgrade, backup, uninstall

```bash
cd ~/pi5-family-firewall && git pull
sudo ff-backup                         # safety copy first
sudo ./installer/install.sh            # re-runs safely, keeps your config and data
```

- Backups: nightly at 03:00 to `/var/lib/family-firewall/backups`, plus **Settings > Backup and restore** and `sudo ff-backup` / `sudo ff-restore <file>`. See [docs/backup-restore.md](docs/backup-restore.md).
- Uninstall: turn the router's DHCP back on, then `sudo ./installer/uninstall.sh` (add `--purge` to delete data and AdGuard Home).

---

## 13. Repository layout

```text
pi5-family-firewall/
  README.md                 this guide
  config/                   firewall.env.example (all settings, documented)
  installer/                preflight.sh, install.sh, configure-network.sh (ff-cutover), uninstall.sh
  policyd/                  ff_policyd.py (root daemon), nft_render.py (ruleset renderer)
  backend/app/              FastAPI app: auth, db, policy engine, scheduler, collectors, AdGuard sync, demo
  frontend/                 dashboard (HTML/CSS/JS, no build step), login, kiosk page, vendored Chart.js and font
  kiosk/                    text-mode screen for SPI displays
  network/                  dnsmasq, Caddy and sysctl templates
  services/systemd/         ff-policyd, ff-web, ff-kiosk, ff-kiosk-tty units
  migrations/               SQLite schema
  scripts/                  ff-recover, ff-status, ff-reset-password, ff-backup, ff-restore, AdGuard setup, screenshots
  tests/                    unit, integration (API security), netns (real kernel enforcement)
  docs/                     architecture, topology, hardware, security, limitations, operations, recovery, backup, testing, API
```

API documentation is generated live at **https://192.168.1.53/api/docs** (OpenAPI, sign in first). See [docs/api.md](docs/api.md).

## License

Copyright (C) 2026 Ramy REDA.

This program is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License version 3** (GPL-3.0) as published by the Free Software Foundation. It is distributed WITHOUT ANY WARRANTY; see [LICENSE](LICENSE) for the full text.

Bundled third-party files keep their own licenses: Chart.js (MIT, `frontend/vendor/chart.js.LICENSE.md`) and the Manrope font (SIL Open Font License, `frontend/fonts/Manrope-OFL.txt`). AdGuard Home is downloaded at install time from its official releases (GPL-3.0).
