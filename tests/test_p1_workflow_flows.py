"""P1 workflow regressions with durable SQLite and simulated device boundaries."""
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch
from cryptography.fernet import Fernet

from resolver.rollback_engine import execute_state_bound_repair
from resolver.rollback_snapshot_store import RollbackSnapshotStore
from resolver.transaction_recovery import reconcile_transaction, reconciliation_history
from resolver.multi_step_repair import multi_step_repair, multi_repair_inventory
from resolver.recovery_orchestration import dependency_hold
from resolver.preventive_remediation import preventive_authorized
from resolver.integration_registry import build_connection_checks
from resolver.integration_service import IntegrationService

import test_multi_step_repair as multi
import test_preventive_remediation as preventive


class P1WorkflowTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"ledger.sqlite"
        self.key=Fernet.generate_key()
        self.store=RollbackSnapshotStore(self.db,self.key)
        self.state={"enabled":False}
        self.checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available","rollback_ready"),True)
        self.checks["emergency_stop"]=False

    def test_lost_write_response_reconcile_after_restart_without_replay(self):
        def lost_response(expected,desired):
            self.assertEqual(self.state,expected)
            self.state=dict(desired)
            raise TimeoutError("simulated lost response")
        apply=Mock(side_effect=lost_response)
        restore=Mock()
        health=Mock()
        def execute():
            return execute_state_bound_repair(self.db,"dispatch","safe","device","v1",{"enabled":True},lambda:dict(self.state),apply,restore,health,health,self.checks,self.store,lambda:False,accepted_adapters={"device":"v1"})
        self.assertEqual(execute(),"uncertain")
        self.store=RollbackSnapshotStore(self.db,self.key)
        for _ in range(2):
            result=reconcile_transaction(self.db,self.store,"dispatch","device","v1",lambda:dict(self.state),lambda:True)
            self.assertEqual(result["status"],"desired_state_observed")
            self.assertFalse(result["automatic_replay"])
            self.assertTrue(result["requires_operator_review"])
        self.assertEqual(len(reconciliation_history(self.db,"dispatch")),1)
        self.assertIn(execute(),("blocked","duplicate"))
        apply.assert_called_once()
        restore.assert_not_called()
        health.assert_not_called()
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT state FROM repair_transactions").fetchone()[0],"uncertain")

    def test_dependency_wait_then_multistep_compensation_and_release(self):
        fixture=multi.MultiStepTests("test_success_and_dedup")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        child={"phase":"resolving","grafana":"firing","started":100}
        parent={"phase":"verifying","grafana":"firing"}
        self.assertGreater(dependency_hold(child,[parent],110),0)
        self.assertEqual(fixture.calls,[])
        self.assertGreater(dependency_hold(child,[dict(parent,grafana="resolved")],120),0)
        self.assertEqual(dependency_hold(child,[dict(parent,phase="resolved",grafana="resolved")],120),0)
        fixture.registry["two"]["verify"]=lambda:False
        self.assertEqual(fixture.run_plan(),"rolled_back")
        self.assertEqual(fixture.calls,[("apply","one"),("apply","two"),("restore","two"),("restore","one")])
        self.assertEqual(fixture.state,{"one":False,"two":False})
        with closing(sqlite3.connect(fixture.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM multi_repair_targets").fetchone()[0],0)
        fixture.registry["two"]["verify"]=lambda:True
        self.assertEqual(fixture.run_plan("b"*64),"verified")
        self.assertTrue(all(not row["requires_review"] for row in multi_repair_inventory(fixture.db)))

    def test_preventive_incident_stale_after_restart_never_authorizes_repair(self):
        fixture=preventive.PreventiveRemediationTests("test_exact_once_and_provenance")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        ident=fixture.enqueue()[0]
        with closing(sqlite3.connect(fixture.db)) as db:
            event=json.loads(db.execute("SELECT event FROM incidents WHERE id=?",(ident,)).fetchone()[0])
        self.assertTrue(preventive_authorized(fixture.db,event,fixture.bindings,fixture.now))
        self.assertEqual(fixture.enqueue(),[])
        self.assertFalse(preventive_authorized(fixture.db,event,fixture.bindings,fixture.now+901))
        self.assertEqual(fixture.enqueue(fixture.now+901),[])
        with closing(sqlite3.connect(fixture.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM preventive_deliveries").fetchone()[0],1)
            self.assertEqual(db.execute("SELECT attempts FROM resolver_cases WHERE id=?",(ident,)).fetchone()[0],0)

    def test_qnap_enrollment_credential_rotation_invalidates_health(self):
        service=IntegrationService(self.db,self.key)
        request={"action":"save","integration":"qnap","device":"nas","endpoint":"https://nas","credentials":{"username":"monitor","password":"old"}}
        service.change(request)
        enrollment=[{"integration":"qnap","device":"nas","endpoint":"https://nas"}]
        with patch("resolver.integration_registry.isolated_integration_probe",return_value=True) as probe:
            checks=build_connection_checks(service,enrollment)
            self.assertEqual(checks.check("qnap","nas")["status"],"ok")
            probe.assert_called_once()
            service.change(dict(request,credentials={"username":"monitor","password":"new"}))
            checks=build_connection_checks(service,enrollment)
            self.assertEqual(checks.status("qnap","nas")["status"],"unverified")
            probe.return_value=False
            self.assertEqual(checks.check("qnap","nas")["status"],"failed")
            self.assertEqual(probe.call_count,2)
            self.assertEqual(probe.call_args.args[1]["password"],"new")
