import sqlite3
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
import test_upgrade_v232 as legacy
from resolver.recovery_orchestration import reserve_recovery_target,recovery_reservation_schema
from resolver.training_privacy import training_export_manifest,training_private_row,training_key_id
from resolver.training_pipeline import prepare_training_dataset,training_pipeline_snapshot

class CoreDisasterRecoveryFlows(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env=self.f.env

    def test_backup_to_recovery_candidate_preserves_live_database(self):
        with patch.object(sys,"path",[str(legacy.ROOT/"scripts"),*sys.path]):
            from sqlite_backup import online_backup,verify_backup
            from sqlite_recovery_prepare import prepare_recovery
        self.f.event()
        self.f.phase("resolving")
        self.env["resolver_config"]({**self.env["RESOLVER_DEFAULTS"],"auto_mode":"full"})
        self.assertEqual(reserve_recovery_target(self.f.db,"docker:alloy","alert-1",1,"a"*64),"claimed")
        backup=self.f.base/"backup.db"
        candidate=self.f.base/"candidate.db"
        digest=online_backup(self.f.db,backup)
        result=prepare_recovery(backup,candidate,digest)
        self.assertEqual(result["historical_cases_escalated"],1)
        self.assertFalse(result["automatic_replay"])
        verify_backup(candidate,result["sha256"])
        with sqlite3.connect(candidate) as db:
            import json
            config=json.loads(db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()[0])
            self.assertTrue(config["emergency_stop"])
            self.assertEqual(config["auto_mode"],"safe")
            self.assertEqual(db.execute("SELECT phase FROM resolver_cases").fetchone()[0],"escalated")
            self.assertEqual(db.execute("SELECT state FROM recovery_reservations").fetchone()[0],"quarantined")
        self.assertEqual(self.f.case()["phase"],"resolving")
        self.f.rpc.assert_not_called()

    def test_concurrent_repair_admission_has_exactly_one_winner(self):
        for i in range(12):
            self.f.event(ident="case-"+str(i),fingerprint="fp-"+str(i))
            self.env["resolver_move"]("case-"+str(i),1,"resolving","ready")
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes=list(pool.map(lambda i:reserve_recovery_target(self.f.db,"docker:alloy","case-"+str(i),1,format(i,"064x")),range(12)))
        self.assertEqual(outcomes.count("claimed"),1)
        self.assertEqual(outcomes.count("busy"),11)
        self.assertEqual(len(self.f.rows("recovery_reservations")),1)

    def test_incident_to_private_dataset_staging(self):
        self.f.event()
        self.f.phase("escalated")
        key=b"k"*32
        self.env.update(training_export_key=lambda:key,training_private_row=training_private_row,training_export_manifest=training_export_manifest)
        path=self.f.base/"dataset.jsonl"
        self.env["resolver_export_file"](path)
        result=prepare_training_dataset(self.f.db,path,training_key_id(key))
        self.assertEqual(result["state"],"curation_required")
        self.assertFalse(result["automatic_training"])
        self.assertEqual(prepare_training_dataset(self.f.db,path,training_key_id(key)),result)
        self.assertEqual(len(training_pipeline_snapshot(self.f.db)["datasets"]),1)
        self.assertNotIn(b"fp-1",path.read_bytes())
