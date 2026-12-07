import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.mikrotik_poe_executor_candidate import poe_candidate_execute
from resolver.mikrotik_port_executor_candidate import port_candidate_execute
from resolver.mikrotik_identity_ledger import inspect


class EnrollmentExecutorTests(unittest.TestCase):
    def exercise(self,kind,drift=None,post_drift=False):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/"claims.db"
            dispatch="a"*64
            row=dict(device="crs328",identity="CRS328",serial="LAB123",port="ether10",
                     mac="02:12:34:56:78:90",object_id="*A1",endpoint="ap1",
                     role="access",management_path_id="oob1",topology_sha256="b"*64)
            spec=dict(endpoint="ap1",identity="CRS328",object_id="*A1",role="access",
                      physical_acceptance=True,management_independent=True,max_attempts=2,cooldown_seconds=60)
            evidence=dict(row,protected=False,endpoint_mapped=True,management_independent=True,
                          management_probe_verified=True,disabled=False,application_healthy=False,
                          observed=1000)
            if kind=="poe":
                spec.update(switch="crs328",port="ether10")
                evidence.update(switch="crs328",poe_out="auto-on",overload=False)
                execute=poe_candidate_execute
            else:
                spec.update(device="crs328",interface="ether10",expected_enabled=True)
                evidence.update(interface="ether10",sustained_link_fault=True,
                                cable_fault_suspected=False,unused_unplugged=False,poe_powered=False)
                execute=port_candidate_execute
            proof=dict(evidence,application_healthy=True,running=True,observed=1001)
            if post_drift:
                proof["serial"]="CHANGED"
            calls=[]
            def observe(_):
                calls.append(1)
                return dict(evidence,serial="CHANGED") if drift==len(calls) else dict(evidence)
            def apply(*args):
                with sqlite3.connect(path) as db:
                    self.assertEqual(inspect(db,kind,dispatch)["status"],"RECORDED_CLAIM")
                return True
            action=Mock(side_effect=apply)
            ticks=[1000]
            def verify(*args):
                ticks[0]=1001
                return proof
            result=execute(path,spec,dispatch,observe=observe,admit=lambda *_:True,
                           apply=action,verify=verify,clock=lambda:ticks[0],enrollment=[row])
            if drift:
                action.assert_not_called()
                self.assertEqual(result,"blocked")
            else:
                action.assert_called_once()
                self.assertEqual(result,"uncertain" if post_drift else "verified")
            if path.exists() and drift!=1:
                with sqlite3.connect(path) as db:
                    self.assertEqual(inspect(db,kind,dispatch)["status"],"RECORDED_CLAIM")
                    state=db.execute(f"SELECT state FROM {kind}_execution_claims").fetchone()[0]
                    self.assertEqual(state,result)

    def test_matched_enrollment(self):
        for kind in ("poe","port"):
            with self.subTest(kind=kind):
                self.exercise(kind)

    def test_preflight_drift(self):
        for kind in ("poe","port"):
            for drift in (1,2):
                with self.subTest(kind=kind,drift=drift):
                    self.exercise(kind,drift=drift)

    def test_post_action_identity_drift(self):
        for kind in ("poe","port"):
            with self.subTest(kind=kind):
                self.exercise(kind,post_drift=True)
