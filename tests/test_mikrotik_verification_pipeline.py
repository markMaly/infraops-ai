import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.mikrotik_trusted_enrollment import contract
from resolver.mikrotik_poe_executor_candidate import poe_candidate_execute
from resolver.mikrotik_port_executor_candidate import port_candidate_execute


class VerificationPipelineTests(unittest.TestCase):
    def exercise(self,kind,mode):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/"claims.db"
            row=dict(device="crs328",identity="CRS328",serial="LAB123",port="ether10",
                     mac="02:12:34:56:78:90",object_id="*A1",endpoint="ap1",
                     role="access",management_path_id="oob1",topology_sha256="b"*64)
            spec=dict(endpoint="ap1",identity="CRS328",object_id="*A1",role="access",
                      physical_acceptance=True,management_independent=True,max_attempts=2,cooldown_seconds=60)
            evidence=dict(row,protected=False,endpoint_mapped=True,management_independent=True,
                          management_probe_verified=True,disabled=False,application_healthy=False,
                          observed=1000)
            checks=["https","fdb","link"]
            if kind=="poe":
                spec.update(switch="crs328",port="ether10")
                evidence.update(switch="crs328",poe_out="auto-on",overload=False)
                execute=poe_candidate_execute
                checks.append("poe")
            else:
                spec.update(device="crs328",interface="ether10",expected_enabled=True)
                evidence.update(interface="ether10",sustained_link_fault=True,
                                cable_fault_suspected=False,unused_unplugged=False,poe_powered=False)
                execute=port_candidate_execute
            policy=dict(endpoint="ap1",contract_sha256=contract(row),router_source="crs328",
                        probe_source="probe1",checks=checks)
            ticks=[1000]
            actions=[]
            def apply(*args):
                actions.append(1)
                return True
            def verify(*args):
                ticks[0]=1001
                return dict(evidence,application_healthy=True,running=True,observed=1001)
            def collect(p,started):
                ticks[0]=1012
                if mode=="timeout":
                    raise TimeoutError()
                samples=[dict(p,observed=t,checks={k:True for k in checks}) for t in (1001,1006,1011)]
                if mode=="failed":
                    samples[1]["checks"]["https"]=False
                if mode=="missing":
                    samples.pop()
                return samples
            if mode=="wrong_contract":
                policy["contract_sha256"]="c"*64
            result=execute(path,spec,"a"*64,observe=lambda _:evidence,admit=lambda *_:True,
                           apply=apply,verify=verify,clock=lambda:ticks[0],enrollment=[row],
                           verification_policy=policy,collect_verification=collect)
            expected="verified" if mode=="healthy" else "blocked" if mode=="wrong_contract" else "uncertain"
            self.assertEqual(result,expected)
            self.assertEqual(len(actions),0 if mode=="wrong_contract" else 1)
            if path.exists():
                with sqlite3.connect(path) as db:
                    self.assertEqual(db.execute(f"SELECT state FROM {kind}_execution_claims").fetchone()[0],expected)
                    exists=db.execute("SELECT 1 FROM sqlite_master WHERE name='physical_verification_evidence'").fetchone()
                    if mode=="healthy":
                        self.assertTrue(exists)
                        self.assertEqual(db.execute("SELECT COUNT(*) FROM physical_verification_evidence").fetchone()[0],1)
                    else:
                        self.assertIsNone(exists)

    def test_pipeline(self):
        for kind in ("poe","port"):
            for mode in ("healthy","failed","missing","timeout","wrong_contract"):
                with self.subTest(kind=kind,mode=mode):
                    self.exercise(kind,mode)
