# Operations

## Services

```bash
sudo ff-status                         # one-screen summary
systemctl status ff-policyd ff-web AdGuardHome dnsmasq caddy ff-kiosk
journalctl -u ff-web -f                # dashboard / scheduler log
journalctl -u ff-policyd -f            # firewall apply log
sudo nft list table inet ff            # live ruleset
```

## Files

| Path | What |
|---|---|
| `/etc/family-firewall/firewall.env` | Settings chosen at install |
| `/var/lib/family-firewall/ff.db` | Database |
| `/var/lib/family-firewall/backups/` | Nightly and manual backups |
| `/var/lib/family-firewall/policyd/` | Desired state, current and last-good ruleset, counters |
| `/var/lib/family-firewall/dhcp-hosts` | DHCP reservations (managed) |
| `/etc/dnsmasq.d/family-firewall.conf` | DHCP settings |
| `/etc/caddy/Caddyfile` | HTTPS proxy |
| `/opt/AdGuardHome/` | AdGuard Home |

## Changing settings after install

Edit `/etc/family-firewall/firewall.env`, then re-run `sudo ./installer/install.sh` (keeps data). To change the Pi's IP, also run `sudo ff-cutover ip` again.

## Measuring throughput (do this before relying on it)

On a wired computer behind the Pi:

```bash
# on another machine outside (or use a public iperf3 server)
iperf3 -s
# on the client behind the Pi
iperf3 -c <server> -t 30        # upload
iperf3 -c <server> -t 30 -R     # download
```

Watch `vcgencmd measure_temp` and `vcgencmd get_throttled` during the test. Expected ballpark: gateway mode with a good USB 3 adapter routes close to Gigabit in each direction; single-port mode reaches line speed in one direction, with download + upload combined capped near 940 Mbit/s. Simulation results for 12 devices: [performance.md](performance.md). Your numbers depend on adapter, cables and traffic mix.

## Policy timing

- Changes from the dashboard are pushed immediately (typically under 1 second).
- Schedules are checked every 15 seconds.
- DNS-based blocks take effect when the device's DNS cache expires (AdGuard answers blocked names with a 10 second TTL); apps with open connections may keep working until they reconnect. Full-device blocks cut open connections immediately.

## Clock

Schedules need the correct time. The Pi 5 has a real-time clock (add the optional battery to keep time without power). If the clock is not synchronised, the scheduler freezes at the last applied state and raises a critical alert instead of guessing.

## Disk usage

About 40 MB of database for 30 devices at default retention, plus AdGuard's query log (7 days, typically 50 to 200 MB). Alerts at 90% disk use.
