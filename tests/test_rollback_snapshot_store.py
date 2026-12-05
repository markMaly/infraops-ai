import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from cryptography.fernet import Fernet,InvalidToken
from resolver.rollback_engine import capture_rollback
from resolver.rollback_snapshot_store import RollbackSnapshotStore,interrupted_repair_inventory
from resolver.repair_transaction import execute_repair_transaction

class SnapshotTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.key=Fernet.generate_key()
        self.store=RollbackSnapshotStore(self.db,self.key)
        self.snapshot=capture_rollback("device","v1",lambda:{"label":"private-state-marker"},{"label":"new"})
    def test_restart_and_no_plaintext(self):
        self.store.save("id",self.snapshot)
        self.assertEqual(RollbackSnapshotStore(self.db,self.key).load("id","device","v1"),self.snapshot)
        self.assertNotIn(b"private-state-marker",self.db.read_bytes())
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.save("id",self.snapshot)
    def test_wrong_key_and_identity(self):
        self.store.save("id",self.snapshot)
        with self.assertRaises(InvalidToken):
            RollbackSnapshotStore(self.db,Fernet.generate_key()).load("id","device","v1")
        with self.assertRaises(ValueError):
            self.store.load("id","other","v1")
        with self.assertRaises(ValueError):
            self.store.load("id","device","v2")
    def test_tamper_and_ciphertext_swap(self):
        self.store.save("id",self.snapshot)
        self.store.save("other",self.snapshot)
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE rollback_snapshots SET ciphertext=(SELECT ciphertext FROM rollback_snapshots WHERE dispatch_id='other') WHERE dispatch_id='id'")
        with self.assertRaises(ValueError):
            self.store.load("id","device","v1")
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE rollback_snapshots SET ciphertext=? WHERE dispatch_id='id'",(b"damaged",))
        with self.assertRaises(InvalidToken):
            self.store.load("id","device","v1")
    def test_failed_snapshot_prevents_write(self):
        gates=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available","rollback_ready"),True)
        gates["emergency_stop"]=False
        apply=Mock(return_value=True)
        store=Mock()
        store.save.side_effect=OSError
        self.assertEqual(execute_repair_transaction(self.db,"id","full",{"kind":"write"},gates,apply,Mock(return_value=True),stop=lambda:False,snapshot_store=store,snapshot=self.snapshot),"blocked")
        apply.assert_not_called()
    def test_uncertain_write_is_reconciliation_only(self):
        gates=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available","rollback_ready"),True)
        gates["emergency_stop"]=False
        self.assertEqual(execute_repair_transaction(self.db,"id","full",{"kind":"write"},gates,Mock(side_effect=TimeoutError),Mock(),stop=lambda:False,snapshot_store=self.store,snapshot=self.snapshot),"uncertain")
        self.assertEqual(self.store.load("id","device","v1"),self.snapshot)
        self.assertFalse(interrupted_repair_inventory(self.db)[0]["automatic_replay"])


    def test_process_verified_stays_in_reconciliation_inventory(self):
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE repair_transactions(dispatch_id TEXT PRIMARY KEY,state TEXT,updated REAL)")
            db.execute("INSERT INTO repair_transactions VALUES ('pending','process_verified',100)")
        rows=interrupted_repair_inventory(self.db)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["state"],"process_verified")
        self.assertFalse(rows[0]["automatic_replay"])
