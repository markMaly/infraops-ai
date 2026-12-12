import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.mikrotik_poe_executor_candidate import poe_candidate_execute
from resolver.mikrotik_port_executor_candidate import port_candidate_execute
from resolver.executor_guard import physical_candidate_quarantine


class PhysicalClaimQuarantineTests(unittest.TestCase):
    def test_unresolved_claim_blocks_both_candidates(self):
        for state in (None,"unknown","claimed","executing","uncertain"):
            for history in ("poe","port"):
                for candidate in ("poe","port"):
                    with self.subTest(state=state,history=history,candidate=candidate), tempfile.TemporaryDirectory() as root:
                        path=Path(root)/"claims.db"
                        with sqlite3.connect(path) as db:
                            db.execute(f"CREATE TABLE {history}_execution_claims(dispatch TEXT PRIMARY KEY,device TEXT,port TEXT,created REAL,state TEXT)")
                            db.execute(f"INSERT INTO {history}_execution_claims VALUES (?,?,?,?,?)",("a"*64,"other","ether11",1,state))
                            self.assertTrue(physical_candidate_quarantine(db))
                        spec=dict(endpoint="ap1",identity="crs328",object_id="*A1",role="access",
                                  physical_acceptance=True,management_independent=True,max_attempts=3,cooldown_seconds=60)
                        if candidate=="poe":
                            spec.update(switch="crs328",port="ether10")
                            evidence=dict(spec,protected=False,endpoint_mapped=True,disabled=False,
                                          poe_out="auto-on",application_healthy=False,overload=False,observed=1000)
                            execute=poe_candidate_execute
                        else:
                            spec.update(device="crs328",interface="ether10",expected_enabled=True)
                            evidence=dict(spec,protected=False,endpoint_mapped=True,disabled=False,
                                          sustained_link_fault=True,application_healthy=False,cable_fault_suspected=False,
                                          unused_unplugged=False,poe_powered=False,observed=1000)
                            execute=port_candidate_execute
                        apply=Mock()
                        self.assertEqual(execute(path,spec,"b"*64,observe=lambda _:evidence,
                            admit=lambda *_:True,apply=apply,verify=Mock(),clock=lambda:1000),"blocked")
                        apply.assert_not_called()
