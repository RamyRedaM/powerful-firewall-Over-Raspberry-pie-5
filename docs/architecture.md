# Architecture

![Architecture](images/architecture.svg)

## Components and boundaries

| Process | User | Listens on | Does |
|---|---|---|---|
| `ff-policyd` | root (capabilities limited by systemd) | Unix socket `/run/family-firewall/policyd.sock` (mode 0660, group `ffweb`) | Validates desired state, renders the nftables ruleset, checks it with `nft -c`, applies it atomically, keeps the last known-good copy, reports counters and set contents, writes DHCP reservations |
| `ff-web` | `ffweb` (no capabilities) | `127.0.0.1:8080` | Dashboard, JSON API, authentication, policy engine, scheduler, device discovery, traffic accounting, AdGuard Home sync, health checks, backups |
| Caddy | `caddy` | `192.168.1.53:443` (+80 redirect, +8443 AdGuard UI) | TLS termination with its local CA, reverse proxy |
| AdGuard Home | root (its own service) | `:53` DNS, `127.0.0.1:3000` UI/API | DNS filtering, per-client settings, query log, statistics |
| dnsmasq | `dnsmasq` | DHCP `:67` on the LAN only, DNS disabled (`port=0`) | Leases and reservations |
| `ff-kiosk` | `ffkiosk` | none | cage + Chromium showing `http://127.0.0.1:8080/kiosk` |

The web process never edits firewall rules or runs root commands. It sends a complete **desired state** to `ff-policyd`:

```json
{
  "blocked":     [{"mac": "d8:3a:dd:11:aa:05", "ip": "192.168.1.40"}],
  "protected":   [{"mac": "3c:22:fb:10:aa:01", "ip": "192.168.1.20"}],
  "port_blocks": [{"ip": "192.168.1.41", "tag": "steam", "rules": [{"proto": "udp", "ports": "27015-27050"}]}],
  "accounting":  [{"ip": "192.168.1.40"}, {"ip": "192.168.1.41"}],
  "lockdown":    false
}
```

`ff-policyd` accepts only these commands: `ping`, `apply`, `counters`, `sets`, `status`, `rollback`, `set_reservations`. It checks the caller with `SO_PEERCRED` (root or the `ffweb` group), validates every MAC, IP, port and tag against strict patterns, refuses to block a protected device or the Pi itself, and never invokes a shell.

## Data flow of a rule

1. Admin saves a rule (for example *Kids bedtime*, group Children, block internet, schedule Bedtime). The API validates it, stores it and writes an audit record.
2. The **reconciler** (every 15 s, and immediately after any change) loads all devices, rules, schedules, overrides and settings, and asks the policy engine for each device's **effective policy** at this moment.
3. It builds the desired firewall state and the desired AdGuard Home client settings. If either differs from what was last applied, it pushes it (`ff-policyd apply`, AdGuard `clients/update` + `filtering/set_rules`).
4. `ff-policyd` renders a complete ruleset, runs `nft -c` (dry run), banks the byte counters, and loads the new table in **one transaction** (`table inet ff {}; delete table inet ff; table inet ff {...}`). On any error the previous ruleset stays untouched.
5. The device page shows *Configured > Applied*, and **Verify now** compares the kernel's live block set and AdGuard's client settings with what the engine wants.

Because the reconciler is **level-triggered** (it computes "what should be true now" rather than firing one-off jobs), a reboot, crash, late tick or clock correction can never leave a schedule stuck. After a restart it converges on the next tick. Late ticks are logged as events.

## Policy engine (backend/app/policy.py)

Precedence for internet access, first level that decides wins:

1. Protected admin device: never restricted
2. Emergency lockdown: blocked
3. Device level: newest active temporary override, else active rules (highest priority wins, block beats allow at equal priority)
4. Group level: same
5. Whole network level: same
6. Unknown-device default (block unconfirmed devices if configured)

Apps and categories are layered whole network, then group, then device. At each level, "allow" rules remove what lower levels blocked, then that level's blocks are added.

Schedules are evaluated in local wall-clock time of the configured timezone (see [schedule.py](../backend/app/schedule.py)). Overnight windows, several windows per day, date ranges and holidays are supported. The next transition for each device is computed from all schedule boundaries, override start/end and rule expiry times over the next 8 days.

## nftables ruleset (policyd/nft_render.py)

One table, `inet ff`:

- `input` (policy drop): loopback, established, ICMP (rate limited), DHCP, DNS from the LAN, management ports 22/80/443/8443 from the LAN (or only from protected admin devices with `FF_MGMT_ACCESS=admins`). AdGuard's port 3000 is never reachable from the network.
- `forward` (policy drop): drop IPv6, lockdown, blocked MAC/IP sets in both directions, DNS-over-TLS/QUIC (853) for non-admin devices, per-device port blocks, per-device accounting counters, then allow LAN to internet.
- `dstnat`: redirect every plain DNS query (UDP/TCP 53) from the LAN to the Pi.
- `srcnat`: masquerade (single-port mode: LAN to non-LAN; gateway mode: out of the WAN).

Blocked-device rules sit **before** the `established,related` accept, so pausing a device also cuts connections that are already open.

## Storage and retention

SQLite in WAL mode at `/var/lib/family-firewall/ff.db`. Traffic is stored as one row per device per minute (14 days), per hour (90 days) and per day (400 days); events 180 days; audit log 365 days. All adjustable in Settings. Estimated size for 30 devices: about 40 MB at steady state. AdGuard Home keeps its own query log (7 days) and statistics (30 days).

## Background tasks (ff-web)

| Task | Every | Notes |
|---|---|---|
| reconcile | 15 s + on change | firewall, DNS filter, DHCP reservations |
| traffic | 10 s | reads per-device counters; live chart buffer; minute rows |
| discovery | 30 s | DHCP leases + neighbour table; new device alerts; IP conflict detection |
| health | 30 s | internet reachability, DNS, DHCP, CPU, RAM, SSD, temperature, throttling, IPv6 bypass |
| next-changes | 60 s | next scheduled transition per device |
| rollup | 5 min | hourly and daily aggregates |
| retention | 6 h | deletes old rows, expired sessions |
| nightly backup | 03:00 | JSON config backup, keeps 30 |
