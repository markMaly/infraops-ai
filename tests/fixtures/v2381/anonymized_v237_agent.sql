-- Anonymized V2.37-shaped agent SQLite fixture (no secrets, no PII).
-- Applied by tests/test_v2381_production_e2e.py for real migration + ready probes.
-- FIX-109: canonical Emergency Stop must be explicit in resolver_settings (never
-- treat a missing row as a successful engaged-stop proof).

PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT OR REPLACE INTO settings(key,value) VALUES('emergency_stop','1');
INSERT OR REPLACE INTO settings(key,value) VALUES('recovery_mode','observe');

-- Canonical executor/agent stop plane (unified_agent_stop_active).
CREATE TABLE IF NOT EXISTS resolver_settings (
  id INTEGER PRIMARY KEY,
  data TEXT NOT NULL
);
INSERT OR REPLACE INTO resolver_settings(id, data) VALUES (
  1,
  '{"emergency_stop":true,"auto_mode":"safe","ai_mode":"cloud_only","analysis_model":"gpt-test","resolution_model":"gpt-test","verification_model":"gpt-test"}'
);

-- Must match runtime resolver_worker_heartbeat INSERT (4 columns).
-- A wider pre-created schema makes INSERT VALUES (?,?,?,?) raise OperationalError
-- (Jira / Resolver / ingestion workers) because CREATE IF NOT EXISTS will not rebuild.
CREATE TABLE IF NOT EXISTS resolver_heartbeat (
  worker TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  updated REAL NOT NULL,
  errors INTEGER NOT NULL
);

-- V2.14 incident queue tables (also created at app import; kept here for harness probes).
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  event TEXT NOT NULL,
  state TEXT NOT NULL,
  created REAL,
  updated REAL,
  session TEXT,
  report TEXT,
  proposal TEXT
);
CREATE TABLE IF NOT EXISTS incident_aliases (
  event_id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS operator_config (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated REAL NOT NULL,
  source TEXT NOT NULL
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

-- Grafana /health/inventory integration surface (infra_inventory sources).
CREATE TABLE IF NOT EXISTS infra_inventory_v221 (
  source TEXT NOT NULL,
  entity TEXT NOT NULL,
  data TEXT NOT NULL,
  seen REAL NOT NULL,
  present INTEGER NOT NULL,
  PRIMARY KEY(source, entity)
);
CREATE TABLE IF NOT EXISTS infra_sync_v221 (
  source TEXT PRIMARY KEY,
  checked REAL NOT NULL,
  success INTEGER NOT NULL
);
-- checked timestamps are refreshed by the E2E seeder to "now" so age_seconds stays fresh.
INSERT OR REPLACE INTO infra_inventory_v221(source,entity,data,seen,present) VALUES
  ('grafana','datasource:fixture','{"uid":"fixture","name":"Fixture","type":"prometheus"}',strftime('%s','now'),1),
  ('prometheus','target:fixture','{"job":"fixture"}',strftime('%s','now'),1),
  ('routeros_enrollment','device:fixture','{"name":"fixture"}',strftime('%s','now'),1);
INSERT OR REPLACE INTO infra_sync_v221(source,checked,success) VALUES
  ('grafana', strftime('%s','now'), 1),
  ('prometheus', strftime('%s','now'), 1),
  ('routeros_enrollment', strftime('%s','now'), 1);
