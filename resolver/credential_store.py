"""Credential storage foundation. Requires cryptography and an externally provisioned Fernet key."""
import json
import sqlite3
from contextlib import closing

class CredentialStore:
    def __init__(self, database, key):
        from cryptography.fernet import Fernet
        self.database = database
        self.cipher = Fernet(key)
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS integration_credentials (
                integration TEXT NOT NULL, device TEXT NOT NULL,
                ciphertext BLOB NOT NULL, PRIMARY KEY(integration, device))""")

    @staticmethod
    def _identity(integration, device):
        if not all(isinstance(v, str) and v.strip() and len(v) <= 256
                   for v in (integration, device)):
            raise ValueError("Invalid credential identity")
        return integration, device

    @staticmethod
    def _invalidate_check(db, identity):
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='integration_check_status'").fetchone():
            db.execute("DELETE FROM integration_check_status WHERE integration=? AND device=?", identity)

    def put(self, integration, device, credentials):
        identity = self._identity(integration, device)
        if not isinstance(credentials, dict) or not credentials:
            raise ValueError("Invalid credential profile")
        payload = self.cipher.encrypt(json.dumps({
            "identity": identity, "credentials": credentials
        }).encode("utf-8"))
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT OR REPLACE INTO integration_credentials VALUES (?,?,?)",
                       (*identity, payload))
            self._invalidate_check(db, identity)

    def resolve(self, integration, device):
        identity = self._identity(integration, device)
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT ciphertext FROM integration_credentials WHERE integration=? AND device=?",
                             identity).fetchone()
        if row is None:
            raise KeyError("Credential profile not configured")
        data = json.loads(self.cipher.decrypt(row[0]))
        if (not isinstance(data, dict) or set(data) != {"identity", "credentials"}
                or not isinstance(data["identity"], list) or tuple(data["identity"]) != identity
                or not isinstance(data["credentials"], dict) or not data["credentials"]):
            raise ValueError("Invalid credential profile identity or payload")
        return data["credentials"]

    def list_profiles(self):
        with closing(sqlite3.connect(self.database)) as db:
            return [{"integration": i, "device": d, "configured": True}
                    for i, d in db.execute("SELECT integration,device FROM integration_credentials ORDER BY integration,device")]

    def delete(self, integration, device):
        identity = self._identity(integration, device)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("DELETE FROM integration_credentials WHERE integration=? AND device=?", identity)
            self._invalidate_check(db, identity)

    def rotate_encryption_key(self, new_key):
        """Offline maintenance only: stop all users of the old key first.

        Re-encrypt all integration profiles atomically. No key material or
        decrypted profiles are returned. This does not rotate operator_config
        secrets, external credentials, or backups.
        """
        from cryptography.fernet import Fernet
        replacement = Fernet(new_key)
        with closing(sqlite3.connect(self.database, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("SELECT integration,device,ciphertext FROM integration_credentials").fetchall()
            for integration, device, ciphertext in rows:
                identity = self._identity(integration, device)
                raw = self.cipher.decrypt(ciphertext)
                payload = json.loads(raw)
                if (not isinstance(payload, dict) or set(payload) != {"identity", "credentials"}
                        or not isinstance(payload["identity"], list) or tuple(payload["identity"]) != identity
                        or not isinstance(payload["credentials"], dict) or not payload["credentials"]):
                    raise ValueError("Invalid credential profile identity or payload")
                encrypted = replacement.encrypt(raw)
                if db.execute("UPDATE integration_credentials SET ciphertext=? WHERE integration=? AND device=? AND ciphertext=?",
                              (encrypted, integration, device, ciphertext)).rowcount != 1:
                    raise RuntimeError("Credential profile changed during rotation")
        self.cipher = replacement
        return len(rows)
