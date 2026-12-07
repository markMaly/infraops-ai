import sqlite3
import tempfile
import unittest
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken
from resolver.credential_store import CredentialStore


class CredentialRotationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"credentials.db"
        self.key=Fernet.generate_key()
        self.new=Fernet.generate_key()
        self.store=CredentialStore(self.path,self.key)
        self.store.put("technitium","dns1",{"token":"fixture-one"})
        self.store.put("technitium","dns2",{"token":"fixture-two"})

    def test_rotate_all_profiles(self):
        self.assertEqual(self.store.rotate_encryption_key(self.new),2)
        fresh=CredentialStore(self.path,self.new)
        self.assertEqual(fresh.resolve("technitium","dns1"),{"token":"fixture-one"})
        self.assertEqual(fresh.resolve("technitium","dns2"),{"token":"fixture-two"})
        old=CredentialStore(self.path,self.key)
        with self.assertRaises(InvalidToken):
            old.resolve("technitium","dns1")
        self.assertNotIn(b"fixture-one",self.path.read_bytes())

    def test_corrupt_profile_rolls_back_every_update(self):
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE integration_credentials SET ciphertext=? WHERE device='dns2'",(b"corrupt",))
            before=db.execute("SELECT * FROM integration_credentials ORDER BY device").fetchall()
        with self.assertRaises(InvalidToken):
            self.store.rotate_encryption_key(self.new)
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT * FROM integration_credentials ORDER BY device").fetchall(),before)
        self.assertEqual(self.store.resolve("technitium","dns1")["token"],"fixture-one")

    def test_moved_ciphertext_denied(self):
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE integration_credentials SET device='other' WHERE device='dns2'")
        with self.assertRaises(ValueError):
            self.store.rotate_encryption_key(self.new)
        self.assertEqual(self.store.resolve("technitium","dns1")["token"],"fixture-one")

    def test_invalid_key_leaves_store_unchanged(self):
        with self.assertRaises(ValueError):
            self.store.rotate_encryption_key(b"invalid")
        self.assertEqual(self.store.resolve("technitium","dns2")["token"],"fixture-two")
