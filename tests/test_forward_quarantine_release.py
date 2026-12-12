import json
import os
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
from resolver.forward_recovery import sequence_schema,forward_reconcile_abandoned
from resolver.recovery_orchestration import recovery_reservation_schema
from resolver.transaction_recovery import (
    operator_close_transaction,
    operator_release_forward_quarantine,
    production_forward_reconciliation_inventory,
)

class ForwardQuarantineReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.agent=self.base/"agent.sqlite"
        self.ledger=self.base/"automatic-service.sqlite"
        self.sequence="a"*64
        self.dispatch="b"*64
        self.target="service:dns1"
        for path in (self.agent,self.ledger):
            path.touch(mode=0o600)
        # Production trust checks assume a POSIX executor host.
        self.uid=0
        trusted=lambda *args,**kwargs:Mock(st_mode=stat.S_IFREG|0o600,st_uid=self.uid,st_nlink=1)
        self.patches=[
            patch("os.geteuid",return_value=self.uid,create=True),
            patch.object(Path,"lstat",side_effect=trusted),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        with sqlite3.connect(self.agent) as db:
            recovery_reservation_schema(db)
            sequence_schema(db)
            db.execute("CREATE TABLE resolver_cases (id TEXT PRIMARY KEY,generation INTEGER,phase TEXT,grafana TEXT,attempts INTEGER,operation TEXT)")
            db.execute("INSERT INTO resolver_cases VALUES ('case',1,'escalated','firing',1,NULL)")
            db.execute("CREATE TABLE resolver_settings (id INTEGER PRIMARY KEY,data TEXT)")
            db.execute("INSERT INTO resolver_settings VALUES (1,?)",(json.dumps({"auto_mode":"full","emergency_stop":True}),))
            db.execute("CREATE TABLE forward_sequence_bindings (sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,targets TEXT NOT NULL)")
            db.execute("INSERT INTO recovery_sequences VALUES (?,'contract','uncertain',0,10)",(self.sequence,))
            db.execute("INSERT INTO recovery_sequence_steps VALUES (?,?,?,?,10)",(self.sequence,0,self.dispatch,"uncertain"))
            db.execute("INSERT INTO forward_sequence_bindings VALUES (?,'case',1,?)",(self.sequence,json.dumps({"dns1":self.target},sort_keys=True,separators=(",",":"))))
            token=db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,'case',1,?,'forward_claimed',10)",(self.target,self.dispatch)).lastrowid
            db.execute(
                "INSERT INTO forward_step_tokens(dispatch,target,token,sequence_id,step,logical_step,operation) VALUES (?,?,?,?,0,'dns1','start')",
                (self.dispatch,self.target,token,self.sequence),
            )
            db.execute("""CREATE TABLE forward_reconciliation (
                sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,
                previous_state TEXT NOT NULL,disposition TEXT NOT NULL,observed REAL NOT NULL)""")
            db.execute("INSERT INTO forward_reconciliation VALUES (?,'case',1,'claimed','operator_review',10)",(self.sequence,))
        with sqlite3.connect(self.ledger) as db:
            db.execute("CREATE TABLE auto_service_claims(dispatch TEXT PRIMARY KEY,device TEXT,unit TEXT,created REAL)")
            db.execute("INSERT INTO auto_service_claims VALUES (?,'dns1','dns.service',10)",(self.dispatch,))
        self.assertEqual(operator_close_transaction(self.base,"service",self.dispatch,"claim_without_transaction",10,"admin","INFRA-9",lambda:True,lambda:True),"operator_closed")
        self.claims=[{"dispatch":self.dispatch,"target":self.target,"kind":"service"}]

    def release(self,**kwargs):
        params=dict(base=self.base,agent_database=self.agent,sequence_id=self.sequence,expected_claims=self.claims,operator="admin",evidence="INFRA-9",quiescent=lambda:True,stopped=lambda:True)
        params.update(kwargs)
        return operator_release_forward_quarantine(**params)

    def gate(self):
        from resolver.executor_guard import forward_recovery_quarantine
        with sqlite3.connect(self.agent) as db:
            return forward_recovery_quarantine(db)

    def test_release_clears_gate_preserves_tokens_and_history(self):
        self.assertTrue(self.gate())
        self.assertEqual(self.release(),"operator_released")
        self.assertFalse(self.gate())
        self.assertEqual(self.release(),"operator_released")
        with sqlite3.connect(self.agent) as db:
            self.assertEqual(db.execute("SELECT state FROM recovery_sequences WHERE id=?",(self.sequence,)).fetchone(),("blocked",))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM forward_step_tokens").fetchone()[0],1)
            self.assertEqual(db.execute("SELECT state FROM recovery_reservation_history ORDER BY seq").fetchall(),[("forward_claimed",),("operator_released",)])
            self.assertEqual(db.execute("SELECT disposition FROM forward_reconciliation").fetchone(),("operator_released",))
            self.assertEqual(db.execute("SELECT operator,evidence FROM forward_operator_release").fetchone(),("admin","INFRA-9"))

    def test_mismatched_claims_or_evidence_never_release(self):
        self.assertEqual(self.release(expected_claims=[]),"claim_mismatch")
        self.assertEqual(self.release(expected_claims=[{"dispatch":"c"*64,"target":self.target,"kind":"service"}]),"claim_mismatch")
        self.assertEqual(self.release(evidence="INFRA-other"),"closure_mismatch")
        self.assertEqual(self.release(stopped=lambda:False),"blocked")
        self.assertTrue(self.gate())

    def test_active_case_keeps_quarantine(self):
        with sqlite3.connect(self.agent) as db:
            db.execute("UPDATE resolver_cases SET phase='dispatching'")
        self.assertEqual(self.release(),"case_active")
        self.assertTrue(self.gate())

    def test_inventory_lists_forward_operator_review(self):
        rows=production_forward_reconciliation_inventory(self.agent)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["sequence_id"],self.sequence)
        self.assertEqual(rows[0]["disposition"],"operator_review")
        self.assertEqual(rows[0]["claims"],[{"dispatch":self.dispatch,"target":self.target,"kind":"service","dispatch_id":self.dispatch}])
        self.assertTrue(rows[0]["physical_claims"])

    def test_reconcile_abandoned_then_release(self):
        with sqlite3.connect(self.agent) as db:
            db.execute("DELETE FROM forward_reconciliation")
            db.execute("UPDATE recovery_sequences SET state='claimed'")
            db.execute("UPDATE resolver_cases SET generation=2")
        result=forward_reconcile_abandoned(self.agent,clock=lambda:20)
        self.assertEqual(result[0]["disposition"],"operator_review")
        self.assertTrue(self.gate())
        self.assertEqual(self.release(),"operator_released")
        self.assertFalse(self.gate())

    def test_unclosed_executor_claim_blocks_release(self):
        with sqlite3.connect(self.ledger) as db:
            db.execute("UPDATE repair_transactions SET state='process_verified'")
        self.assertEqual(self.release(),"executor_not_closed")
        self.assertTrue(self.gate())
