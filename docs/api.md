# API

The dashboard is a client of a JSON API. Full interactive OpenAPI documentation is served by the Pi at **https://192.168.1.53/api/docs** (and the schema at `/api/openapi.json`), for signed-in users only.

## Authentication

1. `POST /api/auth/login` with `{"username", "password", "totp"?}` sets an HttpOnly session cookie.
2. `GET /api/auth/me` returns the user, role and a **CSRF token**.
3. Every `POST`, `PUT`, `PATCH`, `DELETE` must send header `X-CSRF-Token: <token>`.

Roles: `admin` (everything), `viewer` (read dashboards, no DNS logs, no changes). Authorization is enforced on the server.

## Endpoints (summary)

| Area | Endpoints |
|---|---|
| Auth | `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/password`, `POST /api/auth/totp/setup`, `/enable`, `/disable`, `GET/POST /api/users`, `DELETE /api/users/{id}` |
| Overview | `GET /api/overview` |
| Devices | `GET/POST /api/devices`, `GET/PATCH/DELETE /api/devices/{id}`, `POST /api/devices/{id}/reserve`, `/merge`, `/verify` |
| People & groups | `GET/POST /api/people`, `PUT/DELETE /api/people/{id}`, `GET/POST /api/groups`, `PUT/DELETE /api/groups/{id}` |
| Rules | `GET/POST /api/policies`, `PUT/DELETE /api/policies/{id}`, `GET /api/policies/preview/{device_id}?at=` |
| Internet | `GET/POST /api/overrides`, `DELETE /api/overrides/{id}`, `POST /api/emergency` |
| Schedules | `GET/POST /api/schedules`, `PUT/DELETE /api/schedules/{id}`, `GET/POST /api/holidays`, `DELETE /api/holidays/{id}` |
| Filtering | `GET/POST /api/apps`, `PUT /api/apps/{id}`, `GET /api/services`, `GET /api/categories`, `POST /api/custom-categories`, `DELETE /api/custom-categories/{id}`, `GET/POST /api/domain-rules`, `DELETE /api/domain-rules/{id}` |
| Traffic | `GET /api/traffic/live`, `/series?range=24h,7d,30d,12m` (+`device_id`), `/devices?range=today,week,month`, `/heatmap`, `/kpis`, `GET /api/dns/summary`, `GET /api/dns/log` |
| Events | `GET /api/events?level&category&q&page`, `POST /api/events/{id}/ack`, `GET /api/audit` |
| Reports | `GET /api/reports/summary` (`period`: day or week, `format`: json or csv), `GET /api/export/devices.csv` |
| Settings | `GET/PUT /api/settings`, `GET /api/backup`, `POST /api/backup/now`, `POST /api/restore` |
| System | `GET /api/system/health`, `POST /api/system/reapply`, `POST /api/system/rollback` |
| Kiosk | `GET /api/kiosk` (Pi itself or signed-in users) |

## Example: pause a device for 45 minutes

```bash
B=https://192.168.1.53
curl -sk -c jar -H 'Content-Type: application/json' -d '{"username":"admin","password":"..."}' $B/api/auth/login
CSRF=$(curl -sk -b jar $B/api/auth/me | python3 -c 'import sys,json;print(json.load(sys.stdin)["csrf"])')
curl -sk -b jar -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"target_type":"device","target_id":"<device-uuid>","kind":"pause","minutes":45}' $B/api/overrides
```

## Policy daemon protocol (internal)

One JSON object per line over `/run/family-firewall/policyd.sock`: `{"cmd": "apply", "state": {...}}`. Commands: `ping`, `apply`, `counters`, `sets`, `status`, `rollback`, `set_reservations`. Only root and the `ffweb` group can connect.
