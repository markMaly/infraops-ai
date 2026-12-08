import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

from resolver.mikrotik_poe_executor_candidate import poe_candidate_execute
from resolver.mikrotik_port_executor_candidate import port_candidate_execute


class FinalPhysicalPreflightTests(unittest.TestCase):
    def test_late_changes_block_both_candidates(self):
        for kind,execute in (("poe",poe_candidate_execute),("port",port_candidate_execute)):
            for change in ({"protected":True},{"object_id":"*B2"},
                           {"endpoint_mapped":False},{"management_independent":False},
                           {"application_healthy":True},{"role":"uplink"}):
                with self.subTest(kind=kind,change=change), tempfile.TemporaryDirectory() as tmp:
                    path=Path(tmp)/"db"
                    spec=dict(endpoint="host",identity="switch1",object_id="*A1",role="access",
                              physical_acceptance=True,management_independent=True,max_attempts=2,cooldown_seconds=60)
                    if kind=="poe":
                        spec.update(switch="switch1",port="ether5")
                        extra=dict(poe_out="auto-on",overload=False)
                    else:
                        spec.update(device="switch1",interface="ether5",expected_enabled=True)
                        extra=dict(sustained_link_fault=True,cable_fault_suspected=False,
                                   unused_unplugged=False,poe_powered=False)
                    evidence=dict(spec,protected=False,endpoint_mapped=True,disabled=False,
                                  application_healthy=False,observed=100,**extra)
                    calls=[]
                    def observe(_):
                        calls.append(1)
                        if len(calls)==3:
                            with closing(sqlite3.connect(path)) as db:
                                self.assertEqual(db.execute("SELECT state FROM "+kind+"_execution_claims").fetchone()[0],"executing")
                            return dict(evidence,**change)
                        return dict(evidence)
                    apply=Mock(return_value=True)
                    verify=Mock()
                    self.assertEqual(execute(path,spec,"a"*64,observe=observe,admit=lambda *_:True,
                                             apply=apply,verify=verify,clock=lambda:100),"blocked")
                    self.assertEqual(len(calls),3)
                    apply.assert_not_called()
                    verify.assert_not_called()
                    with closing(sqlite3.connect(path)) as db:
                        self.assertEqual(db.execute("SELECT state FROM "+kind+"_execution_claims").fetchone()[0],"blocked")
