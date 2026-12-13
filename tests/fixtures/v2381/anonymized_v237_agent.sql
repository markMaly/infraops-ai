-- Anonymized V2.37-shaped agent SQLite fixture (no secrets, no PII).
-- Applied by tests/test_v2381_production_e2e.py for real migration + ready probes.

PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT OR REPLACE INTO settings(key,value) VALUES('emergency_stop','1');
INSERT OR REPLACE INTO settings(key,value) VALUES('recovery_mode','observe');

CREATE TABLE IF NOT EXISTS resolver_heartbeat (
  worker TEXT PRIMARY KEY,
  status TEXT,
  updated REAL,
  errors INTEGER,
  last_op TEXT,
  current_task TEXT
);

CREATE TABLE IF NOT EXISTS recovery_execution_claims (
  id INTEGER PRIMARY KEY,
  state TEXT NOT NULL,
  target TEXT,
  updated REAL
);

CREATE TABLE IF NOT EXISTS history (
  id INTEGER PRIMARY KEY,
  session TEXT,
  role TEXT,
  content TEXT
);
INSERT INTO history(session,role,content) VALUES('legacy','system','anonymized fixture');
