"""SQLite schema helpers (package surface; runtime embeds twin)."""
from __future__ import annotations

def resolver_jira_outbox_schema(db):
	# Append-only terminal intents. Delivery state remains in jira_delivery:
	# claimed/uncertain operations are never automatically sent a second time.
	db.execute("CREATE TABLE IF NOT EXISTS resolver_jira_outbox (incident TEXT NOT NULL,generation INTEGER NOT NULL,fingerprint TEXT NOT NULL,outcome TEXT NOT NULL,created REAL NOT NULL,PRIMARY KEY(incident,generation))")
	db.execute("""CREATE TRIGGER IF NOT EXISTS resolver_jira_outbox_update
		AFTER UPDATE OF outcome ON resolver_episodes
		WHEN NEW.outcome IN ('resolved','escalated','superseded') AND OLD.outcome IS NULL
		BEGIN
		INSERT INTO resolver_jira_outbox VALUES (NEW.incident,NEW.generation,NEW.fingerprint,NEW.outcome,COALESCE(NEW.ended,NEW.started));
		END""")
	db.execute("""CREATE TRIGGER IF NOT EXISTS resolver_jira_outbox_insert
		AFTER INSERT ON resolver_episodes
		WHEN NEW.outcome IN ('resolved','escalated','superseded')
		BEGIN
		INSERT INTO resolver_jira_outbox VALUES (NEW.incident,NEW.generation,NEW.fingerprint,NEW.outcome,COALESCE(NEW.ended,NEW.started));
		END""")
	# Idempotent migration of terminal episodes from older installations.
	db.execute("""INSERT OR IGNORE INTO resolver_jira_outbox
		SELECT incident,generation,fingerprint,outcome,COALESCE(ended,started)
		FROM resolver_episodes WHERE outcome IN ('resolved','escalated','superseded')""")


def resolver_multi_audit_schema(db):
	# Separate observational memory: uncertain repairs must never become
	# successful runbook examples in resolver_memory.
	db.execute("CREATE TABLE IF NOT EXISTS resolver_multi_audit (plan_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,fingerprint TEXT NOT NULL,audit TEXT NOT NULL,updated REAL NOT NULL)")
	db.execute("CREATE TABLE IF NOT EXISTS resolver_multi_audit_poll (plan_id TEXT PRIMARY KEY, last_attempt REAL NOT NULL)")
	db.execute("CREATE TABLE IF NOT EXISTS resolver_multi_jira_delivery (plan_id TEXT NOT NULL,digest TEXT NOT NULL,state TEXT NOT NULL,issue_key TEXT NOT NULL,updated REAL NOT NULL,PRIMARY KEY(plan_id,digest))")


