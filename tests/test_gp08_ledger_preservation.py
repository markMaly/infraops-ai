import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from scripts.m610_migration_validation import compare, REQUIRED


class LedgerPreservationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.before=Path(tmp.name)/"before.db"
        self.after=Path(tmp.name)/"after.db"
        self.ledgers=("recovery_reservation_history","forward_step_tokens",
            "poe_execution_claims","port_execution_claims","physical_identity_evidence",
            "physical_verification_evidence","dns_recovery_reservation","dns_recovery_attempts",
            "dns_recovery_fences","dns_recovery_verification","authenticated_recovery_evidence",
            "integration_credentials","operator_config","resolver_settings")
        with closing(sqlite3.connect(self.before)) as db,db:
            for table in (*REQUIRED,*self.ledgers):
                db.execute("CREATE TABLE "+table+"(id INTEGER PRIMARY KEY,data BLOB)")
                db.execute("INSERT INTO "+table+" VALUES (1,?)",(b"original-fixture",))
        os.chmod(self.before,0o600)
        shutil.copy2(self.before,self.after)

    def test_preserved_ledgers(self):
        result=compare(self.before,self.after,repeat=True)
        self.assertEqual(result["status"],"PASS")
        self.assertTrue(set(self.ledgers)<=set(result["tables"]))
        self.assertFalse(result["rollback_authorized"])

    def test_each_ledger_loss_is_detected(self):
        for table in self.ledgers:
            with self.subTest(table=table):
                shutil.copy2(self.before,self.after)
                with closing(sqlite3.connect(self.after)) as db,db:
                    db.execute("DELETE FROM "+table)
                self.assertIn(table+":data_changed",compare(self.before,self.after)["errors"])

    def test_changed_fence_and_removed_authentication_ledger(self):
        with closing(sqlite3.connect(self.after)) as db,db:
            db.execute("UPDATE dns_recovery_fences SET data=?", (b"changed",))
            db.execute("DROP TABLE authenticated_recovery_evidence")
        result=compare(self.before,self.after)
        self.assertEqual(result["status"],"REVIEW_REQUIRED")
        self.assertIn("dns_recovery_fences:data_changed",result["errors"])
        self.assertIn("authenticated_recovery_evidence:removed",result["errors"])
        self.assertNotIn("original-fixture",str(result))
