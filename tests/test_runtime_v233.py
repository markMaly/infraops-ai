import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch,Mock
from resolver import runtime_v233 as r

class LegacyRuntimeTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.db=self.root/"agent.sqlite"
        self.inbox=self.root/"inbox"
        self.inbox.mkdir()
        self.rpc=Mock(side_effect=AssertionError("Legacy runtime must never dispatch"))
        p=patch.multiple(r,create=True,DB=self.db,INBOX=self.inbox,device_rpc=self.rpc)
        p.start()
        self.addCleanup(p.stop)
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE incidents(id TEXT PRIMARY KEY,event TEXT,state TEXT,received REAL,updated REAL,session TEXT,report TEXT,proposal TEXT)")
            db.execute("CREATE TABLE incident_aliases(event_id TEXT PRIMARY KEY,incident_id TEXT)")
        r.resolver_init()
    def event(self,ident="a",fp="fp",status="firing",received=100):
        return {"id":ident,"fingerprint":fp,"status":status,"received":received,"labels":{"alertname":"InfraOps Alloy stopped","infraops_action":"start_alloy"}}
    def ingest(self,*events):
        path=self.inbox/"event.json"
        path.write_text(json.dumps(events))
        r.resolver_ingest()
        return path
    def test_ingestion_alias_duplicate_and_new_generation(self):
        self.assertFalse(self.ingest(self.event()).exists())
        self.assertEqual(r.resolver_case("a")["generation"],1)
        self.ingest(self.event("alias",received=120))
        self.assertIsNone(r.resolver_case("alias"))
        self.assertEqual(r.resolver_case("a")["last_received"],120)
        self.ingest(self.event(received=110))
        self.assertEqual(r.resolver_case("a")["last_received"],120)
        self.ingest(self.event(status="resolved",received=130))
        self.assertEqual(r.resolver_case("a")["grafana"],"resolved")
        self.ingest(self.event(received=140))
        self.assertEqual(r.resolver_case("a")["generation"],2)
        self.rpc.assert_not_called()
    def test_invalid_batch_rolls_back(self):
        path=self.ingest(self.event(),self.event("bad",received="invalid"))
        self.assertTrue(path.with_suffix(".bad").exists())
        self.assertIsNone(r.resolver_case("a"))
        self.rpc.assert_not_called()
    def test_alias_conflict_is_quarantined(self):
        self.ingest(self.event(),self.event("alias",received=120))
        path=self.ingest(self.event("alias",fp="different",received=130))
        self.assertTrue(path.with_suffix(".bad").exists())
        self.assertEqual(r.resolver_case("a")["fingerprint"],"fp")
    def test_all_due_active_phases_escalate_without_rpc(self):
        phases=("diagnosing","planning","resolving","dispatching","awaiting_approval","verifying","verification_review")
        for i,phase in enumerate(phases):
            ident=str(i)
            self.ingest(self.event(ident,fp=ident))
            self.assertTrue(r.resolver_move(ident,1,phase,"legacy",next_at=0))
        for _ in phases:
            r.resolver_tick()
        r.resolver_tick()
        for i in range(len(phases)):
            case=r.resolver_case(str(i))
            self.assertEqual(case["phase"],"escalated")
            self.assertEqual(case["attempts"],0)
            self.assertIsNone(case["operation"])
        self.rpc.assert_not_called()
    def test_generation_guard_and_historical_journal(self):
        self.ingest(self.event())
        self.assertFalse(r.resolver_move("a",2,"resolved","wrong generation"))
        with self.assertRaises(ValueError):
            r.resolver_move("a",1,"resolved","bad field",strategy_index=1)
        self.assertTrue(r.resolver_move("a",1,"escalated","operator required"))
        result=r.incidents_list()[0]
        self.assertEqual(result["state"],"analysis_incomplete")
        self.assertEqual(result["resolver_case"]["phase"],"escalated")
        self.assertEqual(result["resolver_journal"][0]["phase"],"escalated")
    def test_settings_validation_and_persistence(self):
        defaults=r.RESOLVER_DEFAULTS.copy()
        self.assertEqual(r.resolver_settings(),defaults)
        valid=dict(defaults,max_attempts=1,alloy_start_auto_enabled=False)
        self.assertEqual(r.resolver_config(valid)["settings"],valid)
        for changes in ({"max_attempts":True},{"max_attempts":0},{"analysis_model":"unknown"},{"retry_seconds":1},{"verify_seconds":901},{"deadline_seconds":0},{"alloy_start_auto_enabled":1},{"alloy_start_confidence_threshold":True},{"alloy_start_confidence_threshold":float("nan")},{"extra":1}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                r.resolver_config(dict(valid,**changes))
        self.assertEqual(r.resolver_settings(),valid)
    def test_strategy_history_and_interrupted_case(self):
        self.ingest(self.event())
        repair=r.resolver_record_strategy_started("a",1,1,"alloy_start")
        r.resolver_record_strategy_outcome(repair,"unknown",.5,{"test":True})
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT status,confidence FROM resolver_strategies WHERE repair_id=?",(repair,)).fetchone(),("unknown",.5))
        r.resolver_move("a",1,"dispatching","interrupted")
        r.resolver_init()
        self.assertEqual(r.resolver_case("a")["phase"],"escalated")
        self.rpc.assert_not_called()
