# Test report

Run date: 30 November 2026. Environment: Linux x86_64 container (kernel networking with nftables 1.0.9, IPv6 disabled in that kernel), Python 3.13, Chromium (Playwright) for UI checks. **Not yet run on Raspberry Pi 5 hardware**: see "Still to verify on the Pi" below.

## How to run

```bash
pip install -r requirements-dev.txt
python -m pytest                                   # 70 unit + API tests
sudo python3 tests/netns/enforcement_test.py       # 37 real-kernel enforcement checks
```

## Results

| Suite | Result |
|---|---|
| Unit: schedules, DST, overnight, precedence, overrides, expiry, next transition | passed |
| Unit: nftables renderer validation and injection rejection, `nft -c` syntax check of every mode | passed |
| Unit: password hashing, password policy, TOTP (RFC 6238 vector), login rate limiter | passed |
| Integration: API security (auth, CSRF, roles, rate limit, input validation), enforcement path, backup/restore, reports | passed |
| **Total pytest** | **70 / 70 passed** |
| Real-kernel enforcement (network namespaces, real `ff-policyd`) | **37 / 37 passed**, 1 skipped (IPv6: kernel without IPv6) |
| Performance with 12 devices (speed, latency, IPTV, DNS): see [performance.md](performance.md) | no slowdown in one direction; combined down+up capped near 940 Mbit/s in single-port mode |
| UI smoke test: all 12 pages load in Chromium with no console errors | passed |
| Config templates: `dnsmasq --test`, `caddy validate`, `nft -c` on rendered rulesets | passed |
| `bash -n` and shellcheck on installer and tools (warnings only: style) | passed |

### pytest cases

```text
integration/test_api.py::test_unauthenticated_rejected
integration/test_api.py::test_kiosk_only_for_local_or_signed_in
integration/test_api.py::test_security_headers
integration/test_api.py::test_wrong_password_and_rate_limit
integration/test_api.py::test_csrf_required
integration/test_api.py::test_default_password_flag_and_change
integration/test_api.py::test_malformed_policy_rejected
integration/test_api.py::test_block_rule_is_enforced_and_verified
integration/test_api.py::test_pause_and_resume
integration/test_api.py::test_protected_device_cannot_be_paused
integration/test_api.py::test_viewer_cannot_change_policy
integration/test_api.py::test_schedule_crud_and_validation
integration/test_api.py::test_backup_restore_roundtrip
integration/test_api.py::test_reports_and_exports
integration/test_api.py::test_logout_invalidates_session
unit/test_nft_auth.py::test_render_contains_core_rules
unit/test_nft_auth.py::test_gateway_mode_masquerades_on_wan
unit/test_nft_auth.py::test_render_rejects_bad_input[bad0]
unit/test_nft_auth.py::test_render_rejects_bad_input[bad1]
unit/test_nft_auth.py::test_render_rejects_bad_input[bad2]
unit/test_nft_auth.py::test_render_rejects_bad_input[bad3]
unit/test_nft_auth.py::test_render_rejects_bad_input[bad4]
unit/test_nft_auth.py::test_render_rejects_bad_input[bad5]
unit/test_nft_auth.py::test_render_rejects_bad_input[bad6]
unit/test_nft_auth.py::test_render_rejects_bad_input[bad7]
unit/test_nft_auth.py::test_bad_interface_name_rejected
unit/test_nft_auth.py::test_nft_accepts_ruleset[False-single]
unit/test_nft_auth.py::test_nft_accepts_ruleset[False-gateway]
unit/test_nft_auth.py::test_nft_accepts_ruleset[True-single]
unit/test_nft_auth.py::test_nft_accepts_ruleset[True-gateway]
unit/test_nft_auth.py::test_parse_counters
unit/test_nft_auth.py::test_password_hash_roundtrip
unit/test_nft_auth.py::test_password_policy
unit/test_nft_auth.py::test_totp_known_vector
unit/test_nft_auth.py::test_login_limiter
unit/test_schedule_policy.py::test_overnight_every_day[20-59-False]
unit/test_schedule_policy.py::test_overnight_every_day[21-0-True]
unit/test_schedule_policy.py::test_overnight_every_day[23-59-True]
unit/test_schedule_policy.py::test_overnight_every_day[0-0-True]
unit/test_schedule_policy.py::test_overnight_every_day[6-59-True]
unit/test_schedule_policy.py::test_overnight_every_day[7-0-False]
unit/test_schedule_policy.py::test_overnight_every_day[12-0-False]
unit/test_schedule_policy.py::test_selected_weekdays_mon_thu
unit/test_schedule_policy.py::test_weekend_only_and_week_boundary
unit/test_schedule_policy.py::test_multiple_windows_one_day
unit/test_schedule_policy.py::test_whole_day_window
unit/test_schedule_policy.py::test_holiday_and_date_range
unit/test_schedule_policy.py::test_dst_spring_forward_keeps_wall_clock
unit/test_schedule_policy.py::test_dst_fall_back
unit/test_schedule_policy.py::test_validation
unit/test_schedule_policy.py::test_group_bedtime_blocks_kid_at_night_only
unit/test_schedule_policy.py::test_protected_admin_is_never_blocked
unit/test_schedule_policy.py::test_emergency_beats_everything_else
unit/test_schedule_policy.py::test_device_allow_beats_group_block
unit/test_schedule_policy.py::test_same_level_block_wins_at_equal_priority_allow_wins_with_higher_priority
unit/test_schedule_policy.py::test_temporary_pause_and_expiry
unit/test_schedule_policy.py::test_one_hour_exception_overrides_schedule
unit/test_schedule_policy.py::test_newest_override_wins_within_level
unit/test_schedule_policy.py::test_policy_expiry
unit/test_schedule_policy.py::test_unknown_device_default
unit/test_schedule_policy.py::test_apps_and_categories_layering
unit/test_schedule_policy.py::test_next_transition_overnight
```

### Enforcement test output

```text

== single-port mode ==
  PASS  baseline: kid reaches internet before firewall
  PASS  policyd applies base ruleset
  PASS  allowed device reaches internet (routed via Pi, NAT)
  PASS  plain DNS to an outside server is redirected to the Pi
  PASS  DNS-over-TLS (853) is refused
  PASS  admin device may use DoT (protected)
  SKIP  IPv6 forwarding test (this kernel has IPv6 disabled)
  PASS  dashboard/SSH port reachable from LAN
  PASS  AdGuard UI port 3000 NOT reachable from LAN
  PASS  per-device byte counters increase
  PASS  block applied
  PASS  blocked device cannot reach internet (IPv4)
  PASS  other device still online
  PASS  blocked device still gets DNS from the Pi
  PASS  blocked device still reaches the Pi (management stays up)
  PASS  byte counters survive a ruleset re-apply
  PASS  verify: kernel set lists the blocked IP
  PASS  refuses to block a protected admin device
  PASS  rejects injection attempt
  PASS  failed update leaves previous rules in force (atomic)
  PASS  port profile: game port blocked
  PASS  port profile: web still works
  PASS  port profile does not affect others
  PASS  lockdown: kid offline
  PASS  lockdown: other offline
  PASS  lockdown: protected admin online
  PASS  (simulated reboot) rules gone
  PASS  after restart the block is restored
  PASS  rollback to last known-good works
  PASS  fail-closed: unreadable policy at boot => clients offline
  PASS  fail-closed: Pi itself still reachable for repair
  PASS  admins-only management: kid cannot open the dashboard port
  PASS  admins-only management: admin can
  PASS  unprivileged user is refused by policyd

== gateway mode (two interfaces) ==
  PASS  gateway: client reaches internet through NAT (no route back without it)
  PASS  gateway: SSH from WAN side is refused
  PASS  gateway: blocked device offline
  PASS  gateway: other device online

37/37 enforcement checks passed
```

## Coverage of the acceptance criteria (spec section 18.5)

| # | Criterion | Status |
|---|---|---|
| 1 | All managed clients route through the Pi | Logic verified in namespaces (single and gateway). **Verify on your network** with the steps below |
| 2 | IPv4 and IPv6 enforcement tested | IPv4 verified. IPv6 drop rule verified syntactically; runtime IPv6 check skipped here (kernel without IPv6). **Run the netns test on the Pi**, where IPv6 is available |
| 3 | Device identity stable enough | MAC + reservation + merge implemented and tested; depends on turning off private MACs on kids' devices |
| 4 | Block/resume per device | Verified (kernel + API) |
| 5 | Schedules survive reboot | Daemon restart restores rules (verified); scheduler is level-triggered (unit tested) |
| 6 | Content filtering works, limits visible | Engine and sync logic tested against a simulated AdGuard Home; **verify with the real AdGuard Home on the Pi** |
| 7 | App rules show enforcement method, no overpromising | Implemented in UI and API (methods, confidence, side effects) |
| 8 | KPIs reconcile with counters | Report totals equal the sum of per-device rows (tested); counters survive re-apply (kernel test) |
| 9 | Backup and restore tested | Round trip tested |
| 10 | Recovery procedure tested | Fail-closed boot, rollback and restore of rules after restart tested in namespaces; `ff-recover` to be exercised on the Pi |

## Still to verify on the Pi (please run these after cutover)

1. `sudo python3 tests/netns/enforcement_test.py` on the Pi (adds the IPv6 check).
2. From a child's device: confirm gateway and DNS are 192.168.1.53 (Wi-Fi details), pause it from the dashboard, confirm no website loads, resume.
3. Block TikTok for that device; confirm tiktok.com no longer loads and the device page **Verify now** shows both checks OK.
4. `iperf3` throughput and temperature under load (docs/operations.md).
5. Reboot the Pi during an active bedtime block; confirm the device is still blocked after boot.
6. `sudo ff-recover open`, then `sudo systemctl start ff-web`.
7. Kiosk on your display (resolution and rotation, docs/kiosk-screen.md).
