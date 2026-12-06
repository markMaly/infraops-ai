import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from resolver.network_auto import network_auto_impact
from resolver.decision_supervisor import arbitrate_recommendations
from resolver.reliability_engineering import evaluate_error_budget,service_slo_enrollment
from resolver.repair_transaction import record_blocked_without_write
from resolver.rollback_engine import production_rollback_status
import sqlite3
import importlib.util

class BugHuntRemediationTests(unittest.TestCase):
    def test_upgrade_flatten_keeps_empty_else_valid(self):
        path=Path(__file__).resolve().parents[1]/"upgrades"/"upgrade-infraops-v235.py"
        spec=importlib.util.spec_from_file_location("upgrade_infraops_v235",path)
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sample="def f(probe=None):\n    if probe is None:\n        if 'local_ai_probe' in globals():\n            probe=local_ai_probe\n        else:\n            from .local_ai_probe import local_ai_probe as probe\n    return probe\n"
        flattened=mod.flatten_module(sample)
        compile(flattened,"flatten","exec")
        self.assertIn("pass  # flattened package import",flattened)
        self.assertNotIn("from .",flattened)

    def test_management_verification_defaults_fail_closed(self):
        target={"instance":"sw:1","device":"sw","interface":"ether5","probe":"endpoint","topology_target":"port5"}
        graph={"port5":["sw"],"endpoint":["port5"]}
        self.assertFalse(network_auto_impact(target,graph,[],[]))
        self.assertTrue(network_auto_impact(target,graph,[],[],management_verified=True))

    def test_duplicate_recovery_blocks_selection(self):
        recs=[
            {"sender":"dns","payload":{"action":"restart_dns","target":"dns1","risk":"low","confidence":"supported_candidate","requires_write":True,"domain":"dns"}},
            {"sender":"incident","payload":{"action":"restart_dns","target":"dns1","risk":"low","confidence":"candidate","requires_write":True,"domain":"incident"}},
        ]
        decision=arbitrate_recommendations(recs,{"emergency_stop":False,"auto_mode":"full"})
        self.assertIsNone(decision["selected"])
        self.assertTrue(any(c["type"]=="duplicate_recovery_requests" for c in decision["conflicts"]))
        self.assertFalse(decision["execution_authorized"])

    def test_error_budget_remaining_semantics(self):
        slo=service_slo_enrollment([{"service":"dns","sli":"availability","objective":99.0,"window_hours":24}])["dns"]
        healthy=evaluate_error_budget("dns",slo,99.5)
        self.assertEqual(healthy["status"],"healthy")
        self.assertAlmostEqual(healthy["error_budget_remaining"],1.0)
        breached=evaluate_error_budget("dns",slo,98.0)
        self.assertEqual(breached["status"],"breached")
        self.assertAlmostEqual(breached["error_budget_remaining"],0.0)
        latency=service_slo_enrollment([{"service":"api","sli":"latency","objective":100.0,"window_hours":24}])["api"]
        under=evaluate_error_budget("api",latency,80.0)
        self.assertEqual(under["status"],"healthy")
        self.assertAlmostEqual(under["error_budget_remaining"],100.0)

    def test_blocked_without_write_prevents_null_quarantine(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            db=str(Path(d)/"ledger.sqlite")
            self.assertTrue(record_blocked_without_write(db,"a"*64,100))
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute("SELECT state FROM repair_transactions").fetchone()[0],"blocked")
            self.assertFalse(record_blocked_without_write(db,"a"*64,101))

    def test_rollback_status_requires_ready_adapters(self):
        status=production_rollback_status()
        self.assertFalse(status["production_execution_enabled"])
        self.assertIn("compiled_adapters",status)

if __name__=="__main__":
    unittest.main()
