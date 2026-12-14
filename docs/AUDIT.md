# Full system audit (Raspberry Pi edition)

Date: 14 December 2026. The same audit as the Mini PC edition ([Powerful-Firewall-Over-Mini-PC](https://github.com/RamyRedaM/Powerful-Firewall-Over-Mini-PC/blob/main/docs/AUDIT.md)), which shares this project's dashboard, policy engine, firewall daemon and DNS-filter code. Every finding there that applies to the Pi edition is fixed here.

Environment: x86-64 cloud VM (kernel 6.18, nftables 1.0.9, no IPv6), Python 3.13, Google Chrome for the browser checks, and a **real AdGuard Home v1.0.2** (official release, checksum verified) for the DNS-filter checks. Not run on Raspberry Pi hardware.

## Summary

| | |
|---|---|
| Problems found | **9** (2 high, 3 medium, 4 low) |
| Fixed | **9 of 9** |
| Automated tests | 81 pytest (was 70), 37 real-kernel enforcement checks, 65-page/dialog browser sweep, setup checked against a real AdGuard Home |
| API routes covered by tests | **76 of 76** |

## Findings

| # | Severity | Area | Problem | Fix |
|---|---|---|---|---|
| 1 | **High** | Installer / DNS filter | With the current AdGuard Home (v1.0.x), `ff_adguard_setup.py` stopped with **HTTP 415** at the Safe Browsing step: it sent a JSON content type with an empty body. Because the installer runs with `set -e`, a fresh install stopped at step 6/10 (AdGuard Home step). | Content type is only sent with a body (setup script and the dashboard's AdGuard client). Verified against AdGuard Home v1.0.2: setup completes |
| 2 | **High** | Sign-in | Until the default password was changed, anyone who signed in with the published `admin` / `Firewall` could change every rule (the dashboard only redirected to Settings; the server did not enforce it). A child on the Wi-Fi could do this between install and first sign-in. | The server now refuses every change except changing the password, setting up two-step sign-in and signing out, until the default password is changed. Test added |
| 3 | Medium | DNS filter | DNSSEC validation was never switched on: the setup sent `enable_dnssec`, but AdGuard Home's setting is `dnssec_enabled`. | Correct key; verified `dnssec_enabled: true` in AdGuard Home |
| 4 | Medium | Installer | The installer always downloaded AdGuard Home's *latest* release; a new major version (as with finding 1) can change its API and break installs without warning. | Pinned to the tested **v1.0.2**, still checksum-verified; `FF_ADGUARD_VERSION=latest` in `firewall.env` follows upstream |
| 5 | Medium | Reports / exports | Device names come from DHCP hostnames, which any device can choose. A device named like `=HYPERLINK(...)` was written as-is into the CSV exports, where Excel or LibreOffice runs it as a formula (CSV injection). | Cells starting with `= + - @`, tab or CR are prefixed with an apostrophe. Test added |
| 6 | Low | API docs | `/api/docs` and `/api/openapi.json` were readable on the LAN without signing in (the API layout only, no data). | Sign-in required (`/api/docs` redirects to the login page) |
| 7 | Low | Activity log | Five actions were not recorded in the admin activity log: deleting a domain rule (for example removing a parent's block), deleting a custom category, deleting a holiday, deleting a user (logged without the name) and saving a backup. | All recorded, with the old values |
| 8 | Low | API | `POST /api/custom-categories` returns the id as `custom:3`, but `DELETE` only accepted `3`. The dashboard worked around it; other API clients would fail. | `DELETE` accepts both forms |
| 9 | Low | Status screen | The kiosk page had no icon, so every load logged a 404 for `/favicon.ico`. | Icon added; `/favicon.ico` redirects to it |

Finding 4 on the Pi: the installer downloads `AdGuardHome_linux_arm64.tar.gz` of the pinned **v1.0.2** (its checksum is published in the release's `checksums.txt`).

## What was checked

- **API (76 routes):** every route refuses requests without a session, every change needs the CSRF token, every admin route refuses viewers, and every route was driven once with valid input and its effect checked (`tests/integration/test_functions.py`).
- **Dashboard:** `tests/ui/ui_audit.py` opened 12 pages, every device page, 16 dialogs, the viewer view, the phone layout and the Pi screen: 65 checks, 0 errors. Every value is escaped by the page templating.
- **Policy engine:** reviewed line by line and covered by the unit tests; no defect found.
- **Firewall daemon:** 37 / 37 real-kernel checks in network namespaces.
- **DNS filter:** `ff_adguard_setup.py` run end to end against AdGuard Home v1.0.2 (it stopped with HTTP 415 before the fix); DNSSEC confirmed on. List downloads could not be checked here (no direct internet for AdGuard Home in the test VM).

## Still to check on the Pi

1. `sudo python3 tests/netns/enforcement_test.py` (adds the IPv6 check).
2. A fresh install on Raspberry Pi OS: step 6 (AdGuard Home) should now complete.
3. AdGuard Home's block lists show rule counts in its own page (https://192.168.1.53:8443) after install.

## Re-running

```bash
pip install -r requirements-dev.txt playwright
python -m pytest                                    # 81 tests, includes every API route
sudo python3 tests/netns/enforcement_test.py
FF_DEMO=1 FF_DB=/tmp/ff-ui.db FF_CONFIG=/nonexistent python -m backend.app.main &
python tests/ui/ui_audit.py http://127.0.0.1:8080   # FF_CHROME=/path/to/chrome if needed
```
