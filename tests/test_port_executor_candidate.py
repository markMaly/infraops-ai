import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.mikrotik_port_executor_candidate import port_candidate_execute
from resolver.mikrotik_poe_executor_candidate import poe_candidate_execute

class PortCandidateTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.spec=dict(device="CRS310",interface="ether5",endpoint="host",identity="CRS310",object_id="*A1",role="access",physical_acceptance=True,management_independent=True,expected_enabled=True,max_attempts=2,cooldown_seconds=60)
        self.evidence=dict(self.spec,protected=False,endpoint_mapped=True,disabled=False,sustained_link_fault=True,application_healthy=False,cable_fault_suspected=False,unused_unplugged=False,poe_powered=False,observed=100)
        self.apply=Mock(return_value=True)
        self.verify=Mock(return_value=dict(self.spec,application_healthy=True,running=True,disabled=False,observed=101))
    def run_candidate(self,dispatch="a"*64):
        return port_candidate_execute(self.db,self.spec,dispatch,observe=lambda _:self.evidence,admit=lambda *_:True,apply=self.apply,verify=self.verify,clock=lambda:100)
    def test_verified_and_duplicate(self):
        self.assertEqual(self.run_candidate(),"verified")
        self.assertEqual(self.run_candidate(),"blocked")
        self.apply.assert_called_once()
    def test_protected_and_poe_ports_blocked(self):
        for key in ("protected","poe_powered","cable_fault_suspected"):
            self.evidence[key]=True
            self.assertEqual(self.run_candidate(),"blocked")
            self.evidence[key]=False
        self.spec["role"]="uplink"
        self.assertEqual(self.run_candidate(),"blocked")
        self.apply.assert_not_called()
    def test_timeout_blocks_other_candidate(self):
        self.apply.side_effect=TimeoutError
        self.assertEqual(self.run_candidate(),"uncertain")
        spec=dict(switch="CRS328",port="ether10",endpoint="ap1",identity="CRS328",object_id="*B1",role="access",physical_acceptance=True,management_independent=True,max_attempts=2,cooldown_seconds=60)
        evidence=dict(spec,protected=False,endpoint_mapped=True,disabled=False,poe_out="auto-on",application_healthy=False,overload=False,observed=100)
        apply=Mock()
        self.assertEqual(poe_candidate_execute(self.db,spec,"b"*64,observe=lambda _:evidence,admit=lambda *_:True,apply=apply,verify=Mock(),clock=lambda:100),"blocked")
        apply.assert_not_called()
    def test_uncertain_poe_blocks_port(self):
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE poe_execution_claims(dispatch TEXT PRIMARY KEY,device TEXT,port TEXT,created REAL,state TEXT)")
            db.execute("INSERT INTO poe_execution_claims VALUES (?,?,?,?,?)",("b"*64,"CRS328","ether10",1,"uncertain"))
        self.assertEqual(self.run_candidate(),"blocked")
        self.apply.assert_not_called()

    def test_candidate_claim_quarantines_production_guard(self):
        from resolver.executor_guard import distributed_coordination_quarantine
        self.apply.side_effect=TimeoutError
        self.assertEqual(self.run_candidate(),"uncertain")
        with sqlite3.connect(self.db) as db:
            self.assertTrue(distributed_coordination_quarantine(db))

    def test_verified_claim_does_not_quarantine_guard(self):
        from resolver.executor_guard import distributed_coordination_quarantine
        self.assertEqual(self.run_candidate(),"verified")
        with sqlite3.connect(self.db) as db:
            self.assertFalse(distributed_coordination_quarantine(db))
