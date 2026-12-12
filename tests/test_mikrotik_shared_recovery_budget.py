import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.mikrotik_poe_executor_candidate import poe_candidate_execute
from resolver.mikrotik_port_executor_candidate import port_candidate_execute


class SharedRecoveryBudgetTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"claims.db"

    def history(self, kind, created, device="CRS328", port="Ether10"):
        with sqlite3.connect(self.path) as db:
            db.execute(f"CREATE TABLE IF NOT EXISTS {kind}_execution_claims(dispatch TEXT PRIMARY KEY,device TEXT,port TEXT,created REAL,state TEXT)")
            db.execute(f"INSERT INTO {kind}_execution_claims VALUES (?,?,?,?,?)",
                       ("a"*64,device,port,created,"verified"))

    def attempt(self, kind, maximum=3):
        spec=dict(endpoint="ap1",identity="crs328",object_id="*A1",role="access",
                  physical_acceptance=True,management_independent=True,max_attempts=maximum,cooldown_seconds=60)
        if kind=="poe":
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
        apply=Mock(return_value=False)
        result=execute(self.path,spec,"b"*64,observe=lambda _:evidence,admit=lambda *_:True,
                       apply=apply,verify=Mock(),clock=lambda:1000)
        return result,apply

    def test_poe_respects_mixed_case_port_history(self):
        self.history("port",990)
        result,apply=self.attempt("poe")
        self.assertEqual(result,"blocked")
        apply.assert_not_called()

    def test_port_respects_mixed_case_poe_history(self):
        self.history("poe",990)
        result,apply=self.attempt("port")
        self.assertEqual(result,"blocked")
        apply.assert_not_called()

    def test_poe_counts_old_port_attempts(self):
        self.history("port",800)
        result,apply=self.attempt("poe",maximum=1)
        self.assertEqual(result,"blocked")
        apply.assert_not_called()

    def test_port_counts_old_poe_attempts(self):
        self.history("poe",800)
        result,apply=self.attempt("port",maximum=1)
        self.assertEqual(result,"blocked")
        apply.assert_not_called()

    def test_other_port_not_in_same_budget(self):
        self.history("port",990,port="ether11")
        result,apply=self.attempt("poe",maximum=1)
        self.assertEqual(result,"uncertain")
        apply.assert_called_once()

    def test_invalid_history_blocks_both_physical_candidates(self):
        for kind,other in (("poe","port"),("port","poe")):
            for ledger in (kind,other):
                for column,value in (("created",None),("created",-1),
                                     ("created","invalid"),("created",float("inf")),
                                     ("device",None),("device",""),
                                     ("port",None),("port"," ")):
                    with self.subTest(kind=kind,ledger=ledger,column=column,value=value):
                        self.path.unlink(missing_ok=True)
                        self.history(ledger,800)
                        with sqlite3.connect(self.path) as db:
                            db.execute(f"UPDATE {ledger}_execution_claims SET {column}=?",(value,))
                        result,apply=self.attempt(kind)
                        self.assertEqual(result,"blocked")
                        apply.assert_not_called()
