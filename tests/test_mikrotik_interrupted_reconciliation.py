import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.mikrotik_interrupted_reconciliation import assess


class InterruptedRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"claims.db"
        self.dispatch="a"*64
        with sqlite3.connect(self.path) as db:
            for kind in ("poe","port"):
                db.execute(f"CREATE TABLE {kind}_execution_claims(dispatch TEXT PRIMARY KEY,device TEXT,port TEXT,created REAL,state TEXT)")
                db.execute(f"INSERT INTO {kind}_execution_claims VALUES (?,?,?,?,?)",
                           (self.dispatch,"crs328","ether10",900,"executing"))

    def run_assessment(self,kind="poe",**changes):
        evidence=dict(device="crs328",port="ether10",observed=998,disabled=False,
                      poe_out="auto-on",running=True,application_healthy=True)
        evidence.update(changes)
        result=assess(self.path,kind,self.dispatch,observe=lambda *args:evidence,clock=lambda:1000)
        self.assertTrue(result["quarantine_retained"])
        self.assertFalse(result["write_authorized"])
        self.assertFalse(result["replay_authorized"])
        self.assertFalse(result["identity_proven"])
        return result["status"]

    def test_interrupted_power_and_port(self):
        self.assertEqual(self.run_assessment(poe_out="off"),"PORT_OR_POWER_OFF")
        self.assertEqual(self.run_assessment("port",disabled=True),"PORT_OR_POWER_OFF")
        self.assertEqual(self.run_assessment(poe_out="forced-on"),"UNEXPECTED_CONFIGURATION")

    def test_healthy_observation_does_not_clear_claim(self):
        for kind in ("poe","port"):
            self.assertEqual(self.run_assessment(kind),"OBSERVED_HEALTHY")
            with sqlite3.connect(self.path) as db:
                self.assertEqual(db.execute(f"SELECT state FROM {kind}_execution_claims").fetchone()[0],"executing")

    def test_endpoint_unhealthy(self):
        self.assertEqual(self.run_assessment(application_healthy=False),"ENDPOINT_UNVERIFIED")
        self.assertEqual(self.run_assessment("port",running=False),"ENDPOINT_UNVERIFIED")

    def test_stale_future_wrong_target(self):
        for changes in ({"observed":950},{"observed":1001},{"observed":900},
                        {"device":"other"},{"port":"ether11"},{"disabled":None}):
            with self.subTest(changes=changes):
                self.assertEqual(self.run_assessment(**changes),"UNVERIFIED")

    def test_concurrent_claim_change(self):
        def observe(*args):
            with sqlite3.connect(self.path) as db:
                db.execute("UPDATE poe_execution_claims SET state='uncertain'")
            return dict(device="crs328",port="ether10",observed=998,disabled=False,
                        poe_out="auto-on",application_healthy=True)
        result=assess(self.path,"poe",self.dispatch,observe=observe,clock=lambda:1000)
        self.assertEqual(result["status"],"CLAIM_CHANGED")
        self.assertFalse(result["write_authorized"])

    def test_missing_database_does_not_create_file(self):
        path=self.path.with_name("absent.db")
        observe=Mock()
        self.assertEqual(assess(path,"poe",self.dispatch,observe=observe)["status"],"UNVERIFIED")
        self.assertFalse(path.exists())
        observe.assert_not_called()

    def test_terminal_claim(self):
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE poe_execution_claims SET state='verified'")
        observe=Mock()
        self.assertEqual(assess(self.path,"poe",self.dispatch,observe=observe)["status"],"TERMINAL_CLAIM")
        observe.assert_not_called()

    def test_cached_probe_before_current_reconciliation(self):
        self.assertEqual(self.run_assessment(observed=994),"UNVERIFIED")
        self.assertEqual(self.run_assessment(observed=995),"OBSERVED_HEALTHY")

    def test_invalid_claim_timestamp_rejected_before_probe(self):
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE poe_execution_claims SET created=-1")
        observe=Mock()
        self.assertEqual(assess(self.path,"poe",self.dispatch,observe=observe,clock=lambda:1000)["status"],"UNVERIFIED")
        observe.assert_not_called()

    def test_clock_regression_and_slow_probe(self):
        for end in (999,1031,True,float("nan")):
            with self.subTest(end=end):
                clock=Mock(side_effect=[1000,end])
                evidence=dict(device="crs328",port="ether10",observed=998,disabled=False,
                              poe_out="auto-on",application_healthy=True)
                result=assess(self.path,"poe",self.dispatch,observe=lambda *args:evidence,clock=clock)
                self.assertEqual(result["status"],"UNVERIFIED")
                self.assertTrue(result["quarantine_retained"])
                self.assertFalse(result["replay_authorized"])
