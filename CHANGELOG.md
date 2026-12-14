# Changelog

## Unreleased
### Full audit (docs/AUDIT.md): 9 findings, all fixed
- High: setup stopped with HTTP 415 on AdGuard Home 1.0 (empty POST with JSON content type), so fresh installs failed
- High: the published default password could change rules until it was changed; now only the password can be changed first
- DNSSEC was never enabled (wrong setting name); AdGuard Home pinned to the tested v1.0.2 (`FF_ADGUARD_VERSION`)
- CSV exports neutralise spreadsheet formulas in device names; API docs need sign-in
- Activity log records rule, category and holiday deletions and backups; category delete accepts its own id; kiosk icon
- Tests: 81 pytest covering every API route, browser sweep of every page and dialog (tests/ui/ui_audit.py)
- License changed from MIT to GNU GPL-3.0

## 1.0.0 (2026-11-30)
First release.
- Single-port and gateway topologies, guided two-phase install with automatic network rollback
- ff-policyd privileged daemon: validated, atomic nftables rules, rollback, fail-closed boot, per-device counters
- Policy engine with device / group / network precedence, temporary pauses and exceptions, emergency lockdown
- Schedules with overnight windows, multiple windows, date ranges and holidays (DST-safe)
- App / service profiles and content categories via AdGuard Home, Safe Search, allow and block lists
- Traffic analytics, DNS statistics, alerts, reports (CSV/JSON), audit log
- Admin dashboard with login, roles, TOTP, CSRF protection; Pi screen kiosk
- Unit, API security and real-kernel enforcement tests
