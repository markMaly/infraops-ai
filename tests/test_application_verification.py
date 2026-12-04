import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.repair_transaction import reconcile_application_verification

class ApplicationVerificationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.agent=Path(tmp.name)/"agent.sqlite"
        self.dispatch="a"*64
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE repair_transactions(dispatch_id TEXT PRIMARY KEY,state TEXT,updated REAL)")
        self.db.execute("INSERT INTO repair_transactions VALUES (?,'process_verified',100)",(self.dispatch,))
        with sqlite3.connect(self.agent) as db:
            db.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,created REAL)")
            db.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,fingerprint TEXT,started REAL,ended REAL,outcome TEXT)")
            db.execute("CREATE TABLE resolver_memory(id TEXT,incident TEXT,fingerprint TEXT,evidence TEXT,created REAL)")
            db.execute("CREATE TABLE recovery_reservations(incident TEXT,generation INTEGER,dispatch TEXT,target TEXT,state TEXT)")
            db.execute("INSERT INTO resolver_outcomes VALUES ('i',1,'fp','verified_repair',1,?,120)",(self.dispatch,))
            db.execute("INSERT INTO resolver_episodes VALUES ('i',1,'fp',90,130,'resolved')")
            db.execute("INSERT INTO resolver_memory VALUES ('i:1','i','fp',?,110)",(json.dumps({"operation":self.dispatch,"device":"dns1","kind":"technitium","independent_health":True}),))
            db.execute("INSERT INTO recovery_reservations VALUES ('i',1,?,'service:dns1','awaiting_executor_ack')",(self.dispatch,))
        self.agent.chmod(0o600)
    def promote(self,target="service:dns1"):
        return reconcile_application_verification(self.db,self.dispatch,target,self.agent,now=140)
    def state(self):
        return self.db.execute("SELECT state FROM repair_transactions").fetchone()[0]
    def test_exact_terminal_proof_promotes_once(self):
        self.assertTrue(self.promote())
        self.assertEqual(self.state(),"application_verified")
        self.assertFalse(self.promote())
        self.assertEqual(self.db.execute("SELECT state FROM repair_transaction_journal").fetchall(),[("application_verified",)])
    def test_wrong_target_and_missing_database(self):
        self.assertFalse(self.promote("service:dns2"))
        self.assertFalse(reconcile_application_verification(self.db,self.dispatch,"service:dns1",self.agent.parent/"missing",now=140))
        self.assertEqual(self.state(),"process_verified")
    def test_conflict_blocks_promotion(self):
        with sqlite3.connect(self.agent) as db:
            db.execute("INSERT INTO resolver_outcomes VALUES ('i',1,'fp','escalated',1,?,125)",(self.dispatch,))
        self.assertFalse(self.promote())
        self.assertEqual(self.state(),"process_verified")
    def test_stale_and_nonterminal_proof(self):
        with sqlite3.connect(self.agent) as db:
            db.execute("UPDATE resolver_memory SET created=99")
        self.assertFalse(self.promote())
        with sqlite3.connect(self.agent) as db:
            db.execute("UPDATE resolver_memory SET created=110")
            db.execute("UPDATE resolver_episodes SET outcome=NULL,ended=NULL")
        self.assertFalse(self.promote())
        self.assertEqual(self.state(),"process_verified")
    def test_legacy_verified_not_promoted(self):
        self.db.execute("UPDATE repair_transactions SET state='verified'")
        self.assertFalse(self.promote())


    def test_journal_failure_rolls_back_promotion(self):
        self.db.execute("CREATE TABLE repair_transaction_journal (seq INTEGER PRIMARY KEY,dispatch_id TEXT,state TEXT,observed REAL)")
        self.db.execute("CREATE TRIGGER reject_journal BEFORE INSERT ON repair_transaction_journal BEGIN SELECT RAISE(ABORT,'journal failure'); END")
        self.assertFalse(self.promote())
        self.db.commit()
        self.assertEqual(self.state(),"process_verified")


    def test_production_ack_promotes_and_is_idempotent(self):
        import os
        import threading
        from unittest.mock import patch
        from resolver import transaction_recovery as recovery
        ledger=self.agent.parent/"automatic-service.sqlite"
        ledger.touch(mode=0o600)
        with sqlite3.connect(ledger) as db:
            db.execute("CREATE TABLE auto_service_claims(dispatch TEXT PRIMARY KEY,device TEXT,unit TEXT,created REAL)")
            db.execute("INSERT INTO auto_service_claims VALUES (?,'dns1','dns.service',90)",(self.dispatch,))
            db.execute("CREATE TABLE repair_transactions(dispatch_id TEXT PRIMARY KEY,state TEXT,updated REAL)")
            db.execute("INSERT INTO repair_transactions VALUES (?,'process_verified',100)",(self.dispatch,))
        q={"_ui":"repair_application_ack","target":"service:dns1","dispatch_id":self.dispatch}
        expected={"status":"application_verified","target":"service:dns1","dispatch_id":self.dispatch}
        with patch.multiple(recovery,create=True,BASE=ledger.parent,LOCK=threading.RLock()),patch.dict(os.environ,{"INFRAOPS_AGENT_STOP_DATABASE":str(self.agent)}):
            self.assertEqual(recovery.production_application_ack(dict(q,target="service:dns2")),{"status":"unavailable"})
            self.assertEqual(recovery.production_application_ack(q),expected)
            self.assertEqual(recovery.production_application_ack(q),expected)
            with sqlite3.connect(ledger) as db:
                self.assertEqual(db.execute("SELECT state FROM repair_transactions").fetchone(),("application_verified",))
                self.assertEqual(db.execute("SELECT state FROM repair_transaction_journal").fetchall(),[("application_verified",)])
                db.execute("DELETE FROM repair_transaction_journal")
            self.assertEqual(recovery.production_application_ack(q),{"status":"unavailable"})
            ledger.chmod(0o644)
            self.assertEqual(recovery.production_application_ack(q),{"status":"unavailable"})
    def test_production_ack_invalid_requests_and_missing_ledger(self):
        import threading
        from unittest.mock import patch
        from resolver import transaction_recovery as recovery
        q={"_ui":"repair_application_ack","target":"service:dns1","dispatch_id":self.dispatch}
        with patch.multiple(recovery,create=True,BASE=self.agent.parent,LOCK=threading.RLock()):
            for bad in (dict(q,path="/tmp/other"),dict(q,dispatch_id="invalid"),dict(q,target="unknown:dns1"),dict(q,_ui="other")):
                with self.assertRaises(ValueError):
                    recovery.production_application_ack(bad)
            self.assertEqual(recovery.production_application_ack(q),{"status":"unavailable"})
