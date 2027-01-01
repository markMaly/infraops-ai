"""Persistence for credential profiles, integrations, diagnostics, and SSH trust."""
import json
import sqlite3
import time
from contextlib import closing, contextmanager


@contextmanager
def integration_management_sqlite(database):
    with closing(sqlite3.connect(database, timeout=30)) as db, db:
        db.execute("PRAGMA busy_timeout=30000")
        db.row_factory = sqlite3.Row
        yield db


def integration_management_ensure_schema(database):
    with integration_management_sqlite(database) as db, db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS credential_profiles (
                id TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                metadata TEXT NOT NULL,
                provider TEXT NOT NULL,
                secret_ref TEXT NOT NULL,
                version INTEGER NOT NULL,
                state TEXT NOT NULL,
                created REAL NOT NULL,
                updated REAL NOT NULL,
                last_validated REAL,
                last_rotated REAL,
                expires_at REAL
            );
            CREATE TABLE IF NOT EXISTS credential_secret_versions (
                profile_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                secret_ref TEXT NOT NULL,
                state TEXT NOT NULL,
                created REAL NOT NULL,
                PRIMARY KEY (profile_id, version)
            );
            CREATE TABLE IF NOT EXISTS credential_ciphertexts (
                secret_ref TEXT PRIMARY KEY,
                ciphertext BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS managed_integrations (
                id TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                payload TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                draft INTEGER NOT NULL,
                config_version INTEGER NOT NULL,
                updated REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS integration_diagnostics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                integration_id TEXT NOT NULL,
                state TEXT NOT NULL,
                result TEXT NOT NULL,
                observed REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ssh_host_trust (
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                fingerprint TEXT NOT NULL,
                state TEXT NOT NULL,
                updated REAL NOT NULL,
                PRIMARY KEY (host, port)
            );
            CREATE TABLE IF NOT EXISTS credential_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                subject TEXT NOT NULL,
                detail TEXT NOT NULL,
                observed REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nordpass_provider_state (
                id INTEGER PRIMARY KEY CHECK (id=1),
                last_sync REAL
            );
            CREATE TABLE IF NOT EXISTS integration_auth_failures (
                profile_id TEXT PRIMARY KEY,
                failures INTEGER NOT NULL,
                locked_until REAL
            );
            """
        )


class IntegrationManagementStore:
    def __init__(self, database):
        self.database = database
        integration_management_ensure_schema(database)

    def put_ciphertext(self, ref, ciphertext):
        with integration_management_sqlite(self.database) as db, db:
            db.execute(
                "INSERT INTO credential_ciphertexts(secret_ref,ciphertext) VALUES (?,?) ON CONFLICT(secret_ref) DO UPDATE SET ciphertext=excluded.ciphertext",
                (ref, ciphertext),
            )

    def get_ciphertext(self, ref):
        with integration_management_sqlite(self.database) as db:
            row = db.execute("SELECT ciphertext FROM credential_ciphertexts WHERE secret_ref=?", (ref,)).fetchone()
        return None if row is None else row["ciphertext"]

    def list_ciphertexts(self):
        with integration_management_sqlite(self.database) as db:
            return [(row["secret_ref"], row["ciphertext"]) for row in db.execute("SELECT secret_ref, ciphertext FROM credential_ciphertexts")]

    def save_profile(self, record):
        with integration_management_sqlite(self.database) as db, db:
            db.execute(
                """INSERT INTO credential_profiles(id,owner,metadata,provider,secret_ref,version,state,created,updated,last_validated,last_rotated,expires_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET owner=excluded.owner,metadata=excluded.metadata,provider=excluded.provider,
                   secret_ref=excluded.secret_ref,version=excluded.version,state=excluded.state,updated=excluded.updated,
                   last_validated=excluded.last_validated,last_rotated=excluded.last_rotated,expires_at=excluded.expires_at""",
                (
                    record["id"], record["owner"], json.dumps(record["metadata"], sort_keys=True), record["provider"],
                    record["secret_ref"], record["version"], record["state"], record["created"], record["updated"],
                    record.get("last_validated"), record.get("last_rotated"), record.get("expires_at"),
                ),
            )
            db.execute(
                "INSERT OR REPLACE INTO credential_secret_versions(profile_id,version,secret_ref,state,created) VALUES (?,?,?,?,?)",
                (record["id"], record["version"], record["secret_ref"], record["state"], record["updated"]),
            )

    def get_profile(self, profile_id):
        with integration_management_sqlite(self.database) as db:
            row = db.execute("SELECT * FROM credential_profiles WHERE id=?", (profile_id,)).fetchone()
        if not row:
            return None
        metadata = json.loads(row["metadata"])
        metadata.update({
            "id": row["id"], "owner": row["owner"], "secret_provider": row["provider"], "secret_ref": row["secret_ref"],
            "version": row["version"], "state": row["state"], "created": row["created"], "updated": row["updated"],
            "last_validated": row["last_validated"], "last_rotated": row["last_rotated"], "expires_at": row["expires_at"],
        })
        return metadata

    def list_profiles(self, owner=None):
        with integration_management_sqlite(self.database) as db:
            if owner:
                rows = db.execute("SELECT id FROM credential_profiles WHERE owner=? ORDER BY id", (owner,)).fetchall()
            else:
                rows = db.execute("SELECT id FROM credential_profiles ORDER BY id").fetchall()
        return [self.get_profile(row["id"]) for row in rows]

    def save_integration(self, record):
        with integration_management_sqlite(self.database) as db, db:
            db.execute(
                """INSERT INTO managed_integrations(id,owner,payload,enabled,draft,config_version,updated)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET owner=excluded.owner,payload=excluded.payload,enabled=excluded.enabled,
                   draft=excluded.draft,config_version=excluded.config_version,updated=excluded.updated""",
                (record["id"], record["owner"], json.dumps(record["payload"], sort_keys=True), 1 if record.get("enabled") else 0,
                 1 if record.get("draft") else 0, record.get("config_version") or 1, record.get("updated") or time.time()),
            )

    def get_integration(self, integration_id):
        with integration_management_sqlite(self.database) as db:
            row = db.execute("SELECT * FROM managed_integrations WHERE id=?", (integration_id,)).fetchone()
        if not row:
            return None
        payload = json.loads(row["payload"])
        payload.update({"id": row["id"], "owner": row["owner"], "enabled": bool(row["enabled"]), "draft": bool(row["draft"]), "config_version": row["config_version"], "updated": row["updated"]})
        return payload

    def list_integrations(self, owner=None):
        with integration_management_sqlite(self.database) as db:
            if owner:
                rows = db.execute("SELECT id FROM managed_integrations WHERE owner=? ORDER BY id", (owner,)).fetchall()
            else:
                rows = db.execute("SELECT id FROM managed_integrations ORDER BY id").fetchall()
        return [self.get_integration(row["id"]) for row in rows]

    def record_diagnostic(self, integration_id, state, result, now=None):
        stamp = time.time() if now is None else now
        with integration_management_sqlite(self.database) as db, db:
            db.execute(
                "INSERT INTO integration_diagnostics(integration_id,state,result,observed) VALUES (?,?,?,?)",
                (integration_id, state, json.dumps(result, sort_keys=True), stamp),
            )

    def latest_diagnostic(self, integration_id):
        with integration_management_sqlite(self.database) as db:
            row = db.execute(
                "SELECT state,result,observed FROM integration_diagnostics WHERE integration_id=? ORDER BY id DESC LIMIT 1",
                (integration_id,),
            ).fetchone()
        if not row:
            return None
        return {"state": row["state"], "result": json.loads(row["result"]), "observed": row["observed"]}

    def audit(self, actor, action, subject, detail, now=None):
        stamp = time.time() if now is None else now
        safe = json.dumps(detail, sort_keys=True) if not isinstance(detail, str) else detail
        for banned in ("password", "token", "private_key", "passphrase", "secret"):
            if banned in safe.lower() and "[redacted]" not in safe.lower():
                safe = json.dumps({"redacted": True})
                break
        with integration_management_sqlite(self.database) as db, db:
            db.execute(
                "INSERT INTO credential_audit(actor,action,subject,detail,observed) VALUES (?,?,?,?,?)",
                (actor, action, subject, safe[:500], stamp),
            )

    def list_audit(self, limit=50):
        with integration_management_sqlite(self.database) as db:
            rows = db.execute("SELECT actor,action,subject,detail,observed FROM credential_audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]

    def ssh_trust_get(self, host, port):
        with integration_management_sqlite(self.database) as db:
            row = db.execute("SELECT fingerprint,state FROM ssh_host_trust WHERE host=? AND port=?", (host, port)).fetchone()
        return None if not row else {"fingerprint": row["fingerprint"], "state": row["state"]}

    def ssh_trust_put(self, host, port, fingerprint, state, now=None):
        stamp = time.time() if now is None else now
        with integration_management_sqlite(self.database) as db, db:
            db.execute(
                "INSERT INTO ssh_host_trust(host,port,fingerprint,state,updated) VALUES (?,?,?,?,?) ON CONFLICT(host,port) DO UPDATE SET fingerprint=excluded.fingerprint,state=excluded.state,updated=excluded.updated",
                (host, port, fingerprint, state, stamp),
            )

    def auth_failure(self, profile_id, *, success, now=None, limit=5, lock_seconds=300):
        stamp = time.time() if now is None else now
        with integration_management_sqlite(self.database) as db, db:
            row = db.execute("SELECT failures, locked_until FROM integration_auth_failures WHERE profile_id=?", (profile_id,)).fetchone()
            failures = 0 if success else ((row["failures"] if row else 0) + 1)
            locked = None if success or failures < limit else stamp + lock_seconds
            db.execute(
                "INSERT INTO integration_auth_failures(profile_id,failures,locked_until) VALUES (?,?,?) ON CONFLICT(profile_id) DO UPDATE SET failures=excluded.failures,locked_until=excluded.locked_until",
                (profile_id, failures, locked),
            )
        return {"failures": failures, "locked_until": locked, "locked": bool(locked and locked > stamp)}

    def nordpass_mark_sync(self, stamp):
        with integration_management_sqlite(self.database) as db, db:
            db.execute(
                "INSERT INTO nordpass_provider_state(id,last_sync) VALUES (1,?) ON CONFLICT(id) DO UPDATE SET last_sync=excluded.last_sync",
                (stamp,),
            )

    def nordpass_last_sync(self):
        with integration_management_sqlite(self.database) as db:
            row = db.execute("SELECT last_sync FROM nordpass_provider_state WHERE id=1").fetchone()
        return None if not row else row["last_sync"]

    def auth_locked(self, profile_id, now=None):
        stamp = time.time() if now is None else now
        with integration_management_sqlite(self.database) as db:
            row = db.execute("SELECT locked_until FROM integration_auth_failures WHERE profile_id=?", (profile_id,)).fetchone()
        return bool(row and row["locked_until"] and row["locked_until"] > stamp)


from resolver.application.ports.integration_management import bind_integration_management
from resolver.infrastructure.secrets.nordpass_provider import (
    nordpass_folder_metadata,
    nordpass_item_metadata,
    nordpass_provider_status,
    nordpass_read_field,
    nordpass_runtime_mode,
)
from resolver.infrastructure.secrets.secret_providers import secret_provider_for

bind_integration_management(
    open_store=IntegrationManagementStore,
    secret_provider_for=secret_provider_for,
    nordpass_provider_status=nordpass_provider_status,
    nordpass_item_metadata=nordpass_item_metadata,
    nordpass_folder_metadata=nordpass_folder_metadata,
    nordpass_read_field=nordpass_read_field,
    nordpass_runtime_mode=nordpass_runtime_mode,
)
