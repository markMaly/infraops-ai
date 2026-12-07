import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

from resolver.repair_transaction import execute_repair_transaction, record_blocked_without_write


class RepairReplayHistoryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"executor.db"
        self.checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available"),True)
        self.checks["emergency_stop"]=False
        self.apply=Mock(return_value=True)
        self.verify=Mock(return_value=True)

    def execute(self,dispatch):
        return execute_repair_transaction(self.db,dispatch,"full",{"kind":"write","rollback_tested":False},self.checks,self.apply,self.verify,stop=lambda:False)

    def test_consumed_dispatch_cannot_replay_after_summary_loss(self):
        self.assertEqual(self.execute("original"),"verified")
        with closing(sqlite3.connect(self.db)) as db,db:
            db.execute("DELETE FROM repair_transactions WHERE dispatch_id='original'")
        self.assertEqual(self.execute("original"),"duplicate")
        self.apply.assert_called_once()
        self.verify.assert_called_once()

    def test_blocked_record_cannot_replace_retained_history(self):
        self.assertTrue(record_blocked_without_write(self.db,"original",now=100))
        with closing(sqlite3.connect(self.db)) as db,db:
            db.execute("DELETE FROM repair_transactions")
        self.assertFalse(record_blocked_without_write(self.db,"original",now=200))
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM repair_transaction_journal").fetchone()[0],1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM repair_transactions").fetchone()[0],0)

    def test_unrelated_dispatch_remains_available(self):
        self.assertTrue(record_blocked_without_write(self.db,"old",now=100))
        self.assertEqual(self.execute("new"),"verified")
        self.apply.assert_called_once()
