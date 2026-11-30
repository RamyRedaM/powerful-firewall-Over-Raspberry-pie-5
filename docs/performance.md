# Performance sanity check: 12 devices

**Question:** with the Pi added in front of the Wi-Fi, will the family notice slower internet or slower response times? Household: 12 devices (3 laptops, 3 iPads, 4 phones, 2 IPTV boxes).

**Short answer:** no, for normal use. Speed in one direction and idle response time were unchanged. The one real limit is in single-port mode: **download + upload combined** cannot exceed about 940 Mbit/s, because all traffic crosses the Pi's one Gigabit port twice. That only matters on a 1 Gbit/s plan when someone saturates both directions at the same moment.

## How it was measured

`tests/netns/performance_test.py` builds the single-port home network inside Linux network namespaces: 12 client devices, the ISP router, an "internet" server and the Pi, with the **real Family Firewall ruleset** loaded by the real `ff-policyd` (12 accounted devices, port-block profiles on two phones, DoT blocking, DNS redirect, IPv6 drop). Each test runs twice: devices going **straight to the router** (baseline, as today) and **through the Pi**.

Link models: the Pi's port is shaped to 1 Gbit/s in each direction (full duplex, like the real port). The ISP line is shaped to 500 Mbit/s and then 1000 Mbit/s. All 12 devices run iperf3 at the same time.

```bash
sudo python3 tests/netns/performance_test.py --isp 500,1000 --seconds 8 --out docs/performance-results.json
```

Raw output: [performance-results.json](performance-results.json). Run date 30 November 2026.

## Results

### Speed (12 devices at once)

| ISP plan | Test | Without Pi | Through Pi | Change |
|---|---|---|---|---|
| 500 Mbit/s | Download, all 12 devices | 479.9 Mbit/s | 481.8 Mbit/s | none |
| 500 Mbit/s | Upload, all 12 devices | 481.2 Mbit/s | 481.4 Mbit/s | none |
| 500 Mbit/s | Download and upload at the same time | 952.1 Mbit/s | 930.9 Mbit/s | -2% |
| 1000 Mbit/s | Download, all 12 devices | 960.0 Mbit/s | 957.3 Mbit/s | -0.3% |
| 1000 Mbit/s | Upload, all 12 devices | 962.8 Mbit/s | 955.9 Mbit/s | -0.7% |
| 1000 Mbit/s | Download and upload at the same time | 1901 Mbit/s | 954 Mbit/s | **-50%** (single-port limit) |

### Response time (round trip to the internet server)

| ISP plan | Condition | Without Pi | Through Pi | Added |
|---|---|---|---|---|
| 500 Mbit/s | Idle, average of 12 devices | 0.086 ms | 0.115 ms | +0.03 ms |
| 1000 Mbit/s | Idle, average of 12 devices | 0.090 ms | 0.113 ms | +0.02 ms |
| 500 Mbit/s | A phone while 11 devices download flat out | 8.3 ms | 11.4 ms | +3.1 ms |
| 1000 Mbit/s | A phone while 11 devices download flat out | 3.8 ms | 13.8 ms | +10 ms |

The idle numbers exclude your real internet distance (typically 5 to 30 ms in the UAE to nearby servers) and Wi-Fi (typically 2 to 10 ms); the Pi adds about 0.03 ms on top. Under full load the extra delay comes from a second queue at the Pi's port. The test shaper keeps up to 20 ms in its queue, which is pessimistic; on the Pi the installer sets `fq_codel` queueing, which is designed to keep this delay low. Either way it only appears when the whole line is saturated.

### IPTV quality while everyone else downloads at full speed

| ISP plan | Stream | Delivered | Packet loss | Jitter |
|---|---|---|---|---|
| 500 Mbit/s | IPTV 1 (25 Mbit/s, 4K) | 25.0 Mbit/s | 0% | 0.23 ms |
| 500 Mbit/s | IPTV 2 (25 Mbit/s, 4K) | 25.0 Mbit/s | 0% | 0.30 ms |
| 1000 Mbit/s | IPTV 1 | 25.0 Mbit/s | 0% | 0.11 ms |
| 1000 Mbit/s | IPTV 2 | 25.0 Mbit/s | 0% | 0.10 ms |

### DNS (website name lookups) through the Pi

| Case | Answer time |
|---|---|
| Name already in the Pi's cache (most lookups) | under 1 ms |
| New name (asks the upstream resolver, simulated at 20 ms) | 20 ms, i.e. the upstream time, nothing added |

This test used dnsmasq as the cache on the Pi (AdGuard Home was not available in the test environment). AdGuard Home also caches answers and serves stale entries instantly while refreshing them ("optimistic cache", turned on by the installer).

### Cost of the firewall rules themselves

With all speed limits removed, one device forwarded through the Pi at 12.3 Gbit/s with the full ruleset versus 13.1 Gbit/s with NAT only (6% difference; a second run showed no difference). On real hardware the Pi's Gigabit port, not the rules, is the bottleneck. Published tests report a Raspberry Pi 5 forwarding at about 940 Mbit/s wire speed with nftables NAT (botmonster.com, "Debian router with nftables").

## What 12 devices actually need

| Devices | Typical peak use | Bandwidth |
|---|---|---|
| 2 IPTV boxes | 4K streaming | 2 x 25 = 50 Mbit/s |
| 3 laptops | video calls, streaming, downloads | 3 x 10 = 30 Mbit/s (bursts higher) |
| 3 iPads | HD video | 3 x 8 = 24 Mbit/s |
| 4 phones | social video, browsing | 4 x 5 = 20 Mbit/s |
| **Total, everyone at once** | | **about 125 Mbit/s** |

That is roughly 13% of what the Pi can pass, so normal family use stays far below every limit measured above. Large downloads (game updates) use whatever is free and are the only case that approaches the line speed.

## Conclusions and settings

1. **Single-port mode is fine for this household** on 500 Mbit/s and 1 Gbit/s plans. Speed tests in one direction show no change.
2. **On a 1 Gbit/s plan**, a speed test that runs download and upload simultaneously (rare) shows about 940 Mbit/s combined. If that matters, use **gateway mode** with a USB 3 adapter, where download and upload use separate ports.
3. **Keep the Pi wired**, with the official power supply and cooler, so it never throttles.
4. **ISP IPTV boxes** (for example e& eLife or du TV): some need the ISP router's own DHCP and DNS to find the ISP's TV servers. If the TV box misbehaves after cutover, open it in **Devices** and tick **Send directly to the router**. The Pi's DHCP then gives that box the router as gateway and DNS, so its traffic no longer passes through the Pi (not filtered, not counted). Restart the box to apply.
5. Re-run the checks on the real Pi after cutover with `iperf3` (docs/operations.md) and a speed test from a wired laptop and from Wi-Fi.

## Limits of this test

- It ran on a 2-core x86 virtual machine, not on a Pi 5. Forwarding behaviour (rules, NAT, queues) is the same Linux code, but the Pi's CPU and Ethernet hardware set the real ceiling; the published 940 Mbit/s figure and your own `iperf3` run on the Pi are the reference.
- Wi-Fi was not simulated. Wi-Fi speed and latency depend on your router/access point and are the same with or without the Pi.
- Internet distance (ISP latency) was not simulated; it adds the same amount with and without the Pi.
