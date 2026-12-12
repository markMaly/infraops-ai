import tempfile
import unittest
import sqlite3
from pathlib import Path
from unittest.mock import patch
from resolver.mikrotik_port_recovery import evaluate_port_recovery,mikrotik_port_recovery_enrollment
from resolver.mikrotik_poe_recovery import mikrotik_poe_collect
from resolver.mikrotik_management_path import mikrotik_management_path_collect,mikrotik_management_path_snapshot

class SwitchChaosTests(unittest.TestCase):
    def test_unrelated_sustained_flag_cannot_arm_port(self):
        spec={"instance":"sw:ether8","device":"sw","interface":"ether8","expected_enabled":True,"role":"access","physical_acceptance":True}
        with patch("resolver.mikrotik_physical_acceptance.port_write_accepted",return_value=True):
            result=evaluate_port_recovery(spec,{"device":"sw","interface":"ether8","link_down":True,"flapping_sustained":True,"observed":100},now=100)
        self.assertFalse(result["automatic_write"])
        with self.assertRaises(ValueError):
            mikrotik_port_recovery_enrollment([spec,dict(spec,instance="alias")])
    def test_poe_claim_survives_timeout_and_stale_health(self):
        spec={"switch":"sw","port":"ether8","endpoint":"ap","max_attempts":2,"cooldown_seconds":60,"redundant_group":"wifi"}
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            mikrotik_poe_collect(db,[spec],[{"switch":"sw","port":"ether8","endpoint":"ap","endpoint_mapped":True,"endpoint_unreachable":True,"independent_app_ok":False,"observed":100}],now=100)
            mikrotik_poe_collect(db,[spec],None,now=500)
            healthy={"switch":"sw","port":"ether8","endpoint":"ap","endpoint_mapped":True,"independent_app_ok":True,"observed":100}
            mikrotik_poe_collect(db,[spec],[healthy],now=501)
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM mikrotik_poe_group_claims").fetchone()[0],1)
            mikrotik_poe_collect(db,[spec],[dict(healthy,observed=502)],now=502)
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM mikrotik_poe_group_claims").fetchone()[0],0)
    def test_management_permission_expires(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            enrollment=[{"executor_id":"nuc","management_device":"ccr","depends_on":[{"kind":"interface","name":"uplink"}],"oob_path":False}]
            change={"executor_id":"nuc","target_kind":"interface","target_name":"ether8"}
            mikrotik_management_path_collect(db,enrollment,change,{"graph_complete":True,"graph_fresh":True,"independent_recovery":False},now=100)
            self.assertTrue(mikrotik_management_path_snapshot(db,101)["executors"][0]["allowed"])
            self.assertFalse(mikrotik_management_path_snapshot(db,221)["executors"][0]["allowed"])
