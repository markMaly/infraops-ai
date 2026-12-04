import tempfile
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import Mock
from cryptography.fernet import Fernet
from resolver.rollback_snapshot_store import RollbackSnapshotStore
from resolver.rollback_engine import capture_rollback
from resolver.transaction_recovery import reconcile_transaction,reconciliation_history

class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.store=RollbackSnapshotStore(self.db,Fernet.generate_key())
        self.store.save("id",capture_rollback("device","v1",lambda:{"enabled":False},{"enabled":True}))
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE repair_transactions(dispatch_id TEXT PRIMARY KEY,state TEXT,updated REAL)")
            db.execute("INSERT INTO repair_transactions VALUES ('id','applying',10)")
    def test_state_classification_never_replays(self):
        for state,expected in [({"enabled":False},"original_state_observed"),({"enabled":True},"desired_state_observed"),({"enabled":True,"other":1},"conflicting_state_observed")]:
            result=reconcile_transaction(self.db,self.store,"id","device","v1",lambda:state,lambda:True)
            self.assertEqual(result["status"],expected)
            self.assertFalse(result["automatic_replay"])
        self.assertEqual(len(reconciliation_history(self.db,"id")),3)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT state FROM repair_transactions").fetchone()[0],"applying")
    def test_not_quiescent_no_read(self):
        read=Mock()
        self.assertEqual(reconcile_transaction(self.db,self.store,"id","device","v1",read,lambda:False)["status"],"executor_not_quiescent")
        read.assert_not_called()
    def test_wrong_identity_or_unavailable_state(self):
        self.assertEqual(reconcile_transaction(self.db,self.store,"id","wrong","v1",Mock(),lambda:True)["status"],"evidence_unavailable")
    def test_transaction_changes_during_read(self):
        def read():
            with sqlite3.connect(self.db) as db:
                db.execute("UPDATE repair_transactions SET state='verified'")
            return {"enabled":True}
        self.assertEqual(reconcile_transaction(self.db,self.store,"id","device","v1",read,lambda:True)["status"],"transaction_changed")
        self.assertEqual(reconciliation_history(self.db,"id"),[])

    def test_production_inventory_reports_orphan_and_ambiguous_claims(self):
        from resolver.transaction_recovery import production_reconciliation_inventory
        ledger=self.db.parent/"automatic-service.sqlite"
        ledger.touch(mode=0o600)
        with sqlite3.connect(ledger) as db:
            db.execute("CREATE TABLE auto_service_claims(dispatch TEXT PRIMARY KEY,device TEXT,unit TEXT,created REAL)")
            db.executemany("INSERT INTO auto_service_claims VALUES (?,'dns1','dns.service',10)",[("orphan",),("ambiguous",),("done",)])
            db.execute("CREATE TABLE repair_transactions(dispatch_id TEXT PRIMARY KEY,state TEXT,updated REAL)")
            db.executemany("INSERT INTO repair_transactions VALUES (?,?,20)",[("ambiguous","uncertain"),("done","verified")])
        rows=production_reconciliation_inventory(self.db.parent)
        self.assertEqual({r["dispatch_id"]:r["state"] for r in rows},{"orphan":"claim_without_transaction","ambiguous":"uncertain"})
        self.assertTrue(all(r["automatic_replay"] is False for r in rows))
        with sqlite3.connect(ledger) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM auto_service_claims").fetchone()[0],3)
    def test_production_inventory_rejects_symlink(self):
        from resolver.transaction_recovery import production_reconciliation_inventory
        (self.db.parent/"automatic-docker.sqlite").symlink_to(self.db)
        self.assertEqual(production_reconciliation_inventory(self.db.parent),[{"ledger":"docker","status":"untrusted","automatic_replay":False}])

    def test_operator_close_requires_stop_and_exact_state(self):
        from resolver.transaction_recovery import operator_close_transaction,production_reconciliation_inventory
        ledger=self.db.parent/"automatic-service.sqlite"
        ledger.touch(mode=0o600)
        dispatch="a"*64
        with sqlite3.connect(ledger) as db:
            db.execute("CREATE TABLE auto_service_claims(dispatch TEXT PRIMARY KEY,device TEXT,unit TEXT,created REAL)")
            db.execute("INSERT INTO auto_service_claims VALUES (?,'dns1','dns.service',10)",(dispatch,))
        def close(state="claim_without_transaction",stamp=10,stop=True,idle=True):
            return operator_close_transaction(self.db.parent,"service",dispatch,state,stamp,"admin","INFRA-123",lambda:idle,lambda:stop)
        self.assertEqual(close(stop=False),"blocked")
        self.assertEqual(close(idle=False),"blocked")
        self.assertEqual(close(stamp=11),"transaction_changed")
        self.assertEqual(close(),"operator_closed")
        self.assertEqual(close(),"transaction_changed")
        with sqlite3.connect(ledger) as db:
            self.assertEqual(db.execute("SELECT state FROM repair_transactions").fetchone()[0],"operator_closed")
            self.assertEqual(db.execute("SELECT operator,evidence FROM operator_reconciliation").fetchone(),("admin","INFRA-123"))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM auto_service_claims").fetchone()[0],1)
        self.assertEqual(production_reconciliation_inventory(self.db.parent)[0]["state"],"operator_closed")
