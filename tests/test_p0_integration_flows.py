"""P0 integration regressions using real SQLite and simulated device boundaries."""
import io
import json
import os
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock,patch

import test_upgrade_v232 as legacy
import test_full_auto_service as service_tests
from resolver.executor_guard import executor_dispatch_fence,trusted_agent_database
from resolver.recovery_orchestration import reserve_recovery_target,mark_recovery_dispatch
from resolver.repair_transaction import execute_repair_transaction
from resolver.wan_health import wan_probe_sample
import resolver.full_auto_service as service


class P0Flows(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env=self.f.env
        self.f.event()
        self.env["resolver_config"]({**self.env["RESOLVER_DEFAULTS"],"auto_mode":"full"})
        os.chmod(self.f.db,0o600)

    def move(self,phase,**values):
        return self.env["resolver_move"]("alert-1",1,phase,"P0 flow",**values)

    def claim(self):
        self.assertTrue(self.move("resolving"))
        self.env["mark_recovery_dispatch"]=mark_recovery_dispatch
        self.assertEqual(reserve_recovery_target(self.f.db,"service:dns1","alert-1",1,"a"*64,staged=True),"claimed")
        self.assertTrue(self.move("dispatching",attempts=1,attempt_at=time.time()))

    def test_illegal_phase_cannot_enqueue_terminal_event(self):
        self.assertFalse(self.move("resolved"))
        self.assertFalse(self.move("dispatching"))
        self.assertEqual(self.f.case()["phase"],"diagnosing")
        self.assertEqual(self.f.rows("resolver_jira_outbox"),[])
        self.f.rpc.assert_not_called()

    def test_terminal_outbox_atomic_rollback_and_recovery(self):
        with legacy.connect(self.f.db) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE resolver_episodes SET outcome='escalated',ended=?",(time.time(),))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM resolver_jira_outbox").fetchone()[0],1)
            db.rollback()
        self.assertEqual(self.f.rows("resolver_jira_outbox"),[])
        self.assertTrue(self.move("escalated"))
        self.assertEqual(len(self.f.rows("resolver_jira_outbox")),1)
        self.env["resolver_init"]()
        self.assertEqual(len(self.f.rows("resolver_jira_outbox")),1)
        client=Mock()
        client.search.return_value=[]
        client.create_incident.return_value="OPS-1"
        self.env["resolver_jira_client"]=lambda:client
        with patch.dict(os.environ,{"INFRAOPS_JIRA_ENABLED":"1","INFRAOPS_JIRA_WRITE_ENABLED":"1","INFRAOPS_JIRA_ISSUE_TYPE_ID":"10001"}):
            self.env["resolver_jira_publish"]()
            self.env["resolver_jira_publish"]()
        client.append_episode.assert_called_once()
        self.assertEqual(self.f.rows("jira_delivery")[0][2],"sent")

    def test_fence_rejects_wrong_target_generation_and_stop(self):
        self.claim()
        self.assertTrue(executor_dispatch_fence("service:dns1","a"*64,self.f.db))
        self.assertFalse(executor_dispatch_fence("service:dns2","a"*64,self.f.db))
        self.assertFalse(executor_dispatch_fence("service:dns1","b"*64,self.f.db))
        self.env["resolver_config"]({**self.env["RESOLVER_DEFAULTS"],"auto_mode":"full","emergency_stop":True})
        self.assertFalse(executor_dispatch_fence("service:dns1","a"*64,self.f.db))
        self.env["resolver_config"]({**self.env["RESOLVER_DEFAULTS"],"auto_mode":"full"})
        with legacy.connect(self.f.db) as db:
            db.execute("UPDATE resolver_cases SET generation=2 WHERE id='alert-1'")
        self.assertFalse(executor_dispatch_fence("service:dns1","a"*64,self.f.db))

    def test_executor_stop_after_audit_revokes_real_fence(self):
        self.claim()
        fx=service_tests.FullAutoServiceTests("test_start_stopped_only_and_no_replay")
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        def audit(entry):
            if entry["status"]=="executing":
                self.env["resolver_config"]({**self.env["RESOLVER_DEFAULTS"],"auto_mode":"full","emergency_stop":True})
        fx.saved.side_effect=audit
        with patch.object(service,"executor_dispatch_fence",side_effect=lambda target,dispatch:executor_dispatch_fence(target,dispatch,self.f.db)):
            self.assertEqual(service.full_auto_service_dispatch(fx.q)["status"],"manual_review")
        fx.ssh.assert_not_called()
        with legacy.connect(service.BASE/"automatic-service.sqlite") as db:
            self.assertEqual(db.execute("SELECT state FROM repair_transactions").fetchone()[0],"uncertain")

    def test_database_hardlink_blocks_fence(self):
        self.claim()
        self.assertTrue(trusted_agent_database(self.f.db))
        alias=self.f.base/"alias.db"
        os.link(self.f.db,alias)
        self.assertFalse(trusted_agent_database(self.f.db))
        self.assertFalse(executor_dispatch_fence("service:dns1","a"*64,self.f.db))
        alias.unlink()
        self.assertTrue(executor_dispatch_fence("service:dns1","a"*64,self.f.db))

    def test_parallel_distinct_targets_respect_global_budget(self):
        for i in range(20):
            self.f.event(ident=f"storm-{i}",fingerprint=f"storm-fp-{i}")
            self.assertTrue(self.env["resolver_move"](f"storm-{i}",1,"resolving","ready"))
        with ThreadPoolExecutor(max_workers=8) as pool:
            result=list(pool.map(lambda i:reserve_recovery_target(self.f.db,f"service:node{i}",f"storm-{i}",1,format(i,"064x"),staged=True),range(20)))
        self.assertEqual(result.count("claimed"),4)
        self.assertEqual(result.count("busy"),16)
        self.assertEqual(len(self.f.rows("recovery_reservations")),4)

    def test_network_quarantine_blocks_other_network_target(self):
        for i in range(2):
            self.f.event(ident=f"net-{i}",fingerprint=f"net-fp-{i}")
            self.assertTrue(self.env["resolver_move"](f"net-{i}",1,"resolving","ready"))
        self.assertEqual(reserve_recovery_target(self.f.db,"network:port1","net-0",1,"b"*64),"claimed")
        with legacy.connect(self.f.db) as db:
            db.execute("UPDATE recovery_reservations SET state='quarantined'")
        self.assertEqual(reserve_recovery_target(self.f.db,"network:port2","net-1",1,"c"*64),"busy")

    def test_live_policy_denial_does_not_invoke_write(self):
        apply,verify=Mock(return_value=True),Mock(return_value=True)
        checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available"),True)
        checks["emergency_stop"]=False
        result=execute_repair_transaction(self.f.base/"ledger.db","a"*64,"full",{"kind":"write"},checks,apply,verify,stop=lambda:False,admission=lambda:False)
        self.assertEqual(result,"blocked")
        apply.assert_not_called()
        verify.assert_not_called()

    def test_mixed_wan_series_never_becomes_evidence(self):
        now=time.time()
        rows=[{"metric":{"job":"infraops-wan","instance":"starlink","infraops_sample":kind,"egress":egress},"value":[now,str(value)]}
              for kind,egress,value in [("value","starlink",1),("timestamp","5g",now)]]
        raw=json.dumps({"status":"success","data":{"resultType":"vector","result":rows}}).encode()
        with patch("urllib.request.build_opener") as factory:
            factory.return_value.open.return_value=io.BytesIO(raw)
            with self.assertRaises(ValueError):
                wan_probe_sample("starlink",now)


    def test_duplicate_case_evidence_denies_dispatch_fence(self):
        self.claim()
        with legacy.connect(self.f.db) as db:
            db.execute("ALTER TABLE resolver_cases RENAME TO original_resolver_cases")
            db.execute("CREATE TABLE resolver_cases AS SELECT * FROM original_resolver_cases")
            db.execute("INSERT INTO resolver_cases SELECT * FROM original_resolver_cases WHERE id='alert-1'")
        self.assertFalse(executor_dispatch_fence("service:dns1","a"*64,self.f.db))

    def test_transaction_claim_and_audit_commit_together(self):
        import sqlite3
        from contextlib import closing
        path=self.f.base/"atomic-ledger.db"
        checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available"),True)
        checks["emergency_stop"]=False
        with closing(sqlite3.connect(path)) as db,db:
            db.execute("CREATE TABLE repair_transaction_journal (seq INTEGER PRIMARY KEY,dispatch_id TEXT,state TEXT,observed REAL)")
            db.execute("CREATE TRIGGER reject_claim BEFORE INSERT ON repair_transaction_journal WHEN NEW.state='claimed' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END")
        apply=Mock(return_value=True)
        with self.assertRaises(sqlite3.Error):
            execute_repair_transaction(path,"dispatch","full",{"kind":"write"},checks,apply,lambda:True,stop=lambda:False)
        apply.assert_not_called()
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM repair_transactions").fetchone()[0],0)

    def test_transaction_state_change_prevents_success_overwrite(self):
        import sqlite3
        from contextlib import closing
        path=self.f.base/"fenced-ledger.db"
        checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available"),True)
        checks["emergency_stop"]=False
        def verify():
            with closing(sqlite3.connect(path)) as db,db:
                db.execute("UPDATE repair_transactions SET state='operator_closed' WHERE dispatch_id='dispatch'")
            return True
        with self.assertRaises(RuntimeError):
            execute_repair_transaction(path,"dispatch","full",{"kind":"write"},checks,lambda:True,verify,stop=lambda:False)
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute("SELECT state FROM repair_transactions").fetchone()[0],"operator_closed")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM repair_transaction_journal WHERE state='verified'").fetchone()[0],0)
