-- Family Firewall schema v1. Applied by backend/app/db.py in a transaction.
PRAGMA foreign_keys = ON;

CREATE TABLE roles (
  name TEXT PRIMARY KEY,
  description TEXT NOT NULL
);
INSERT INTO roles(name, description) VALUES
  ('admin', 'Full control of policies, devices and settings'),
  ('viewer', 'Read-only access to dashboards and reports');

CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin' REFERENCES roles(name),
  totp_secret TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  must_change_pw INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL,
  last_login REAL
);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  created_at REAL NOT NULL,
  last_seen REAL NOT NULL,
  expires_at REAL NOT NULL,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX idx_sessions_user ON sessions(user_id);

CREATE TABLE people (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  color TEXT NOT NULL DEFAULT '#7AA7FF',
  notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE groups (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  builtin INTEGER NOT NULL DEFAULT 0
);
INSERT INTO groups(name, description, builtin) VALUES
  ('Children', 'Kids devices: schedules and content filters apply', 1),
  ('Adults', 'Parents and adults', 1),
  ('Guests', 'Visitors', 1),
  ('IoT', 'TVs, speakers, cameras and smart home devices', 1);

CREATE TABLE devices (
  id TEXT PRIMARY KEY,                    -- stable UUID
  name TEXT NOT NULL DEFAULT '',
  hostname TEXT NOT NULL DEFAULT '',
  mac TEXT UNIQUE,
  ip TEXT,
  ipv6 TEXT NOT NULL DEFAULT '',
  vendor TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL DEFAULT 'unknown',
  person_id INTEGER REFERENCES people(id) ON DELETE SET NULL,
  group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
  reserved_ip TEXT,                       -- DHCP reservation (NULL = dynamic)
  first_seen REAL NOT NULL,
  last_seen REAL,
  last_active REAL,
  online INTEGER NOT NULL DEFAULT 0,
  approved INTEGER NOT NULL DEFAULT 0,    -- admin confirmed identity
  protected INTEGER NOT NULL DEFAULT 0,   -- admin device: can never be blocked
  disabled INTEGER NOT NULL DEFAULT 0,
  log_dns INTEGER NOT NULL DEFAULT 1,     -- privacy: DNS query logging for this device
  notes TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_devices_ip ON devices(ip);
CREATE UNIQUE INDEX idx_devices_reserved ON devices(reserved_ip) WHERE reserved_ip IS NOT NULL;

CREATE TABLE device_identifiers (
  id INTEGER PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,                     -- ip | ipv6 | hostname | mac
  value TEXT NOT NULL,
  first_seen REAL NOT NULL,
  last_seen REAL NOT NULL,
  UNIQUE(device_id, kind, value)
);

CREATE TABLE schedules (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  windows TEXT NOT NULL,                  -- JSON [{"days":[0..6],"start":"21:00","end":"07:00"}]
  start_date TEXT,                        -- optional YYYY-MM-DD
  end_date TEXT,
  skip_holidays INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL
);

CREATE TABLE schedule_exceptions (
  id INTEGER PRIMARY KEY,
  date TEXT NOT NULL,                     -- YYYY-MM-DD holiday / special day
  note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE policies (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  target_type TEXT NOT NULL CHECK (target_type IN ('device','group','all')),
  target_id TEXT,
  action TEXT NOT NULL CHECK (action IN ('block_internet','allow_internet','block_apps','allow_apps','block_categories','allow_categories','safe_search')),
  params TEXT NOT NULL DEFAULT '{}',      -- JSON {"apps":[..]} / {"categories":[..]}
  schedule_id INTEGER REFERENCES schedules(id) ON DELETE SET NULL,
  priority INTEGER NOT NULL DEFAULT 0,
  expires_at REAL,
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL
);
CREATE INDEX idx_policies_target ON policies(target_type, target_id);

CREATE TABLE overrides (
  id INTEGER PRIMARY KEY,
  target_type TEXT NOT NULL CHECK (target_type IN ('device','group','all')),
  target_id TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('pause','allow')),
  starts_at REAL NOT NULL,
  ends_at REAL NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT,
  created_at REAL NOT NULL,
  cancelled INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_overrides_active ON overrides(ends_at, cancelled);

CREATE TABLE app_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  adguard_services TEXT NOT NULL DEFAULT '[]',
  domains TEXT NOT NULL DEFAULT '[]',
  ports TEXT NOT NULL DEFAULT '[]',
  confidence TEXT NOT NULL DEFAULT 'medium',
  false_positive TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  builtin INTEGER NOT NULL DEFAULT 1,
  updated_at REAL NOT NULL
);

CREATE TABLE custom_categories (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  domains TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE domain_rules (               -- allowlist_entries + denylist_entries
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('allow','deny')),
  domain TEXT NOT NULL,
  target_type TEXT NOT NULL CHECK (target_type IN ('device','group','all')),
  target_id TEXT,
  note TEXT NOT NULL DEFAULT '',
  created_at REAL NOT NULL
);

CREATE TABLE traffic_samples (            -- one row per device per minute
  ts INTEGER NOT NULL,
  device_id TEXT NOT NULL,
  up INTEGER NOT NULL,
  down INTEGER NOT NULL,
  PRIMARY KEY (device_id, ts)
) WITHOUT ROWID;
CREATE INDEX idx_samples_ts ON traffic_samples(ts);

CREATE TABLE traffic_hourly (
  ts INTEGER NOT NULL,
  device_id TEXT NOT NULL,
  up INTEGER NOT NULL,
  down INTEGER NOT NULL,
  PRIMARY KEY (device_id, ts)
) WITHOUT ROWID;
CREATE INDEX idx_hourly_ts ON traffic_hourly(ts);

CREATE TABLE traffic_daily (
  day TEXT NOT NULL,
  device_id TEXT NOT NULL,
  up INTEGER NOT NULL,
  down INTEGER NOT NULL,
  PRIMARY KEY (device_id, day)
) WITHOUT ROWID;

CREATE TABLE events (                     -- alerts, firewall, scheduler and system events
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  level TEXT NOT NULL CHECK (level IN ('info','warning','critical')),
  category TEXT NOT NULL,
  message TEXT NOT NULL,
  device_id TEXT,
  data TEXT NOT NULL DEFAULT '{}',
  acknowledged INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_events_ts ON events(ts);
CREATE INDEX idx_events_device ON events(device_id, ts);

CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  username TEXT,
  ip TEXT,
  action TEXT NOT NULL,
  target TEXT,
  old_value TEXT,
  new_value TEXT,
  result TEXT NOT NULL DEFAULT 'ok'
);
CREATE INDEX idx_audit_ts ON audit_log(ts);

CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE backups (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  filename TEXT NOT NULL,
  size INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT ''
);
