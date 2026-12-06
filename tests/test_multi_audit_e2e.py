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
        self.agent.phase("dispatching")
        with legacy.connect(self.agent.db) as db:
            db.execute("INSERT OR REPLACE INTO resolver_settings VALUES (1,?)",(json.dumps(self.env["RESOLVER_DEFAULTS"]),))
        self.fx=MultiStepTests("test_success_and_dedup")
        self.addCleanup(self.fx.doCleanups)
        self.fx.setUp()
        self.plan="a"*64
        self.assertTrue(self.env["resolver_bind_multi_dispatch"]("alert-1",1,self.plan,"test-plan"))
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
