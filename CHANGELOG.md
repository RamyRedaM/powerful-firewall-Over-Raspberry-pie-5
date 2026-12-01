# Changelog

## Unreleased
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
