import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from cryptography.fernet import Fernet
from resolver.credential_store import CredentialStore


class CredentialEnvelopeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "credentials.db"
        self.key = Fernet.generate_key()
        self.store = CredentialStore(self.path, self.key)
        self.store.put("technitium", "dns1", {"token": "fixture-one"})
        self.store.put("technitium", "dns2", {"token": "fixture-two"})

    def test_invalid_authenticated_payloads_are_rejected(self):
        for payload in (
            None, [], {}, {"identity": None, "credentials": {"token": "fixture"}},
            {"identity": ["technitium", "dns2"], "credentials": []},
            {"identity": ["technitium", "dns2"], "credentials": {}},
            {"identity": ["technitium", "dns1"], "credentials": {"token": "fixture"}},
            {"identity": ["technitium", "dns2"], "credentials": {"token": "fixture"}, "unexpected": True},
        ):
            with self.subTest(payload=payload):
                ciphertext = Fernet(self.key).encrypt(json.dumps(payload).encode())
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute("UPDATE integration_credentials SET ciphertext=? WHERE device='dns2'", (ciphertext,))
                    before = db.execute("SELECT * FROM integration_credentials ORDER BY device").fetchall()
                with self.assertRaises(ValueError):
                    self.store.resolve("technitium", "dns2")
                with self.assertRaises(ValueError):
                    self.store.rotate_encryption_key(Fernet.generate_key())
                with closing(sqlite3.connect(self.path)) as db:
                    self.assertEqual(db.execute("SELECT * FROM integration_credentials ORDER BY device").fetchall(), before)
                self.assertEqual(self.store.resolve("technitium", "dns1"), {"token": "fixture-one"})
