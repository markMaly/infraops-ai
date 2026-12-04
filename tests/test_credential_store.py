import sqlite3
import tempfile
import unittest
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken
from resolver.credential_store import CredentialStore

class CredentialStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "credentials.sqlite"
        self.key = Fernet.generate_key()
        self.store = CredentialStore(self.path, self.key)

    def test_device_isolation_and_masked_listing(self):
        self.store.put("technitium", "dns1", {"token": "test-secret-one"})
        self.store.put("technitium", "dns2", {"token": "test-secret-two"})
        self.assertEqual(self.store.resolve("technitium", "dns1")["token"], "test-secret-one")
        self.assertEqual(self.store.resolve("technitium", "dns2")["token"], "test-secret-two")
        self.assertNotIn("test-secret", str(self.store.list_profiles()))
        self.assertNotIn(b"test-secret", self.path.read_bytes())

    def test_rotation_and_deletion(self):
        self.store.put("fibaro", "hc3", {"password": "old"})
        self.store.put("fibaro", "hc3", {"password": "new"})
        self.assertEqual(self.store.resolve("fibaro", "hc3")["password"], "new")
        self.store.delete("fibaro", "hc3")
        with self.assertRaises(KeyError):
            self.store.resolve("fibaro", "hc3")

    def test_wrong_key_fails_closed(self):
        self.store.put("fibaro", "hc3", {"password": "test"})
        other = CredentialStore(self.path, Fernet.generate_key())
        with self.assertRaises(InvalidToken):
            other.resolve("fibaro", "hc3")

    def test_ciphertext_cannot_be_moved_between_devices(self):
        self.store.put("fibaro", "hc3", {"password": "test"})
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE integration_credentials SET device='other'")
        with self.assertRaises(ValueError):
            self.store.resolve("fibaro", "other")

if __name__ == "__main__":
    unittest.main()
