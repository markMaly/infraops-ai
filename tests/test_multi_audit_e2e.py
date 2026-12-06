import hashlib
import json
import os
import time
import unittest
from unittest.mock import Mock,patch
import test_upgrade_v232 as legacy
from test_multi_step_repair import MultiStepTests
from resolver.multi_step_repair import multi_repair_audit
from resolver.jira_sync import JiraHistory

class MultiAuditE2E(unittest.TestCase):
    def setUp(self):
        self.agent=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.agent.doCleanups)
        self.agent.setUp()
        self.agent.event()
        self.env=self.agent.env
        self.agent.phase("resolving")
        with legacy.connect(self.agent.db) as db:
            db.execute("INSERT OR REPLACE INTO resolver_settings VALUES (1,?)",(json.dumps(self.env["RESOLVER_DEFAULTS"]),))
        self.fx=MultiStepTests("test_success_and_dedup")
        self.addCleanup(self.fx.doCleanups)
        self.fx.setUp()
        self.plan="a"*64
        self.assertFalse(self.env["resolver_bind_multi_dispatch"]("alert-1",1,self.plan,"test-plan"))
        self.assertTrue(self.env["resolver_bind_multi_dispatch"]("alert-1",1,self.plan,"test-plan","b"*64))
        self.agent.phase("dispatching")
        self.fx.registry["two"]["verify"]=lambda:False
        self.assertEqual(self.fx.run_plan(),"rolled_back")
        self.agent.rpc.side_effect=lambda q:{"status":"observed","audit":multi_repair_audit(self.fx.db,q["plan_id"])}
        self.flags=dict.fromkeys(("INFRAOPS_JIRA_ENABLED","INFRAOPS_JIRA_WRITE_ENABLED","INFRAOPS_MULTI_AUDIT_ENABLED","INFRAOPS_JIRA_MULTI_REPORT"),"1")
    def test_audit_to_jira_once_without_training_success(self):
        with patch.dict(os.environ,self.flags):
            self.env["resolver_multi_audit_tick"]()
            self.env["resolver_multi_audit_tick"]()
            self.assertEqual(len(self.agent.rows("resolver_multi_audit")),1)
            self.assertEqual(self.agent.rows("resolver_memory"),[])
            with legacy.connect(self.agent.db) as db:
                db.execute("CREATE TABLE jira_delivery (incident TEXT,generation INTEGER,state TEXT,issue_key TEXT,updated REAL,PRIMARY KEY(incident,generation))")
                db.execute("INSERT INTO jira_delivery VALUES ('alert-1',1,'sent','OPS-1',?)",(time.time(),))
            client=JiraHistory("https://example.atlassian.net","OPS","test@example.invalid","test")
            client._write=Mock(return_value={})
            self.env["resolver_jira_client"]=lambda:client
            self.env["resolver_jira_multi_publish"]()
            self.env["resolver_jira_multi_publish"]()
            client._write.assert_called_once()
            self.assertIn("rolled_back",json.dumps(client._write.call_args.args[1]))
            self.assertEqual(self.agent.rows("resolver_multi_jira_delivery")[0][2],"sent")
    def test_wrong_generation_and_duplicate_binding_denied(self):
        self.assertFalse(self.env["resolver_bind_multi_dispatch"]("alert-1",1,self.plan,"test-plan"))
        self.assertFalse(self.env["resolver_record_multi_audit"]("alert-1",2,self.plan))
        self.agent.rpc.assert_not_called()
    def test_ambiguous_jira_delivery_never_replayed(self):
        self.assertTrue(self.env["resolver_record_multi_audit"]("alert-1",1,self.plan))
        with legacy.connect(self.agent.db) as db:
            db.execute("CREATE TABLE jira_delivery (incident TEXT,generation INTEGER,state TEXT,issue_key TEXT,updated REAL,PRIMARY KEY(incident,generation))")
            db.execute("INSERT INTO jira_delivery VALUES ('alert-1',1,'sent','OPS-1',?)",(time.time(),))
        client=Mock()
        client.append_multi_audit.side_effect=TimeoutError
        self.env["resolver_jira_client"]=lambda:client
        with patch.dict(os.environ,self.flags):
            self.env["resolver_jira_multi_publish"]()
            self.env["resolver_jira_multi_publish"]()
        client.append_multi_audit.assert_called_once()
        self.assertEqual(self.agent.rows("resolver_multi_jira_delivery")[0][2],"uncertain")


    def test_unavailable_audits_do_not_starve_newer_plans(self):
        with legacy.connect(self.agent.db) as db:
            for i in range(8):
                self.env["resolver_log"](db,"alert-1","multi_repair_dispatch",
                    {"generation":i+2,"plan_id":format(i+1,"064x"),"plan":"test-plan"})
        seen=[]
        self.env["resolver_record_multi_audit"]=lambda ident,generation,plan_id:seen.append(plan_id) or False
        with patch.dict(os.environ,self.flags):
            self.env["resolver_multi_audit_tick"]()
            self.env["resolver_multi_audit_tick"]()
        self.assertEqual(len(set(seen)),9)

    def test_delivered_history_does_not_starve_new_jira_report(self):
        self.assertTrue(self.env["resolver_record_multi_audit"]("alert-1",1,self.plan))
        with legacy.connect(self.agent.db) as db:
            raw=db.execute("SELECT audit FROM resolver_multi_audit WHERE plan_id=?",(self.plan,)).fetchone()[0]
            db.execute("CREATE TABLE IF NOT EXISTS jira_delivery (incident TEXT,generation INTEGER,state TEXT,issue_key TEXT,updated REAL,PRIMARY KEY(incident,generation))")
            db.execute("INSERT INTO jira_delivery VALUES ('alert-1',1,'sent','OPS-1',?)",(time.time(),))
            for i in range(105):
                ident="history-"+str(i)
                plan_id=format(i+1,"064x")
                db.execute("INSERT INTO resolver_multi_audit VALUES (?,?,?,?,?,?)",(plan_id,ident,1,"historical",raw,1+i))
                db.execute("INSERT INTO jira_delivery VALUES (?,1,'sent','OPS-2',?)",(ident,time.time()))
                db.execute("INSERT INTO resolver_multi_jira_delivery VALUES (?,?,'sent','OPS-2',?)",(plan_id,hashlib.sha256(raw.encode()).hexdigest(),time.time()))
        client=Mock()
        self.env["resolver_jira_client"]=lambda:client
        with patch.dict(os.environ,self.flags):
            self.env["resolver_jira_multi_publish"]()
            self.env["resolver_jira_multi_publish"]()
        client.append_multi_audit.assert_called_once()
        self.assertEqual(client.append_multi_audit.call_args.args[0],"OPS-1")


    def test_jira_positive_reconciliation_does_not_repeat_post(self):
        self.assertTrue(self.env["resolver_record_multi_audit"]("alert-1",1,self.plan))
        with legacy.connect(self.agent.db) as db:
            db.execute("CREATE TABLE IF NOT EXISTS jira_delivery (incident TEXT,generation INTEGER,state TEXT,issue_key TEXT,updated REAL,PRIMARY KEY(incident,generation))")
            db.execute("INSERT INTO jira_delivery VALUES ('alert-1',1,'sent','OPS-1',?)",(time.time(),))
        client=Mock()
        client.append_multi_audit.side_effect=TimeoutError
        client.find_multi_audit.return_value=False
        self.env["resolver_jira_client"]=lambda:client
        with patch.dict(os.environ,self.flags):
            self.env["resolver_jira_multi_publish"]()
            with legacy.connect(self.agent.db) as db:
                db.execute("UPDATE resolver_multi_jira_delivery SET updated=0")
            self.env["resolver_jira_multi_reconcile"]()
            self.assertEqual(self.agent.rows("resolver_multi_jira_delivery")[0][2],"uncertain")
            client.find_multi_audit.return_value=True
            with legacy.connect(self.agent.db) as db:
                db.execute("UPDATE resolver_multi_jira_delivery SET updated=0")
            self.env["resolver_jira_multi_reconcile"]()
            self.env["resolver_jira_multi_publish"]()
        self.assertEqual(self.agent.rows("resolver_multi_jira_delivery")[0][2],"sent")
        client.append_multi_audit.assert_called_once()

    def test_shared_gate_blocks_other_reservations_until_terminal_audit(self):
        from resolver.recovery_orchestration import reserve_recovery_target
        self.assertEqual(reserve_recovery_target(self.agent.db,"docker:alloy","alert-1",1,"d"*64),"busy")
        self.assertTrue(self.env["resolver_record_multi_audit"]("alert-1",1,self.plan))
        with legacy.connect(self.agent.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM recovery_multi_gate").fetchone()[0],0)
