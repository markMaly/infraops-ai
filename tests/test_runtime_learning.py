import json
import hashlib
import sqlite3
import time
import unittest
from unittest.mock import Mock
import test_upgrade_v232 as legacy
from resolver.recovery_orchestration import recovery_reservation_schema
from resolver.training_privacy import training_private_row,training_export_manifest
from resolver.training_manifest_validator import validate_training_manifest

class RuntimeLearningTests(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env=self.f.env
        self.f.event()
        self.dispatch="a"*64
        self.now=time.time()-100
        with sqlite3.connect(self.f.db) as db:
            db.execute("UPDATE resolver_episodes SET started=?,ended=?,outcome='resolved'",(self.now-120,self.now))
            db.execute("INSERT INTO resolver_outcomes VALUES ('alert-1',1,'fp-1','verified_repair',1,?,'private detail',?)",(self.dispatch,self.now-1))
    def rows(self):
        return [json.loads(row) for row in self.env["resolver_training_rows_internal"]()]
    def acknowledge(self):
        with sqlite3.connect(self.f.db) as db:
            recovery_reservation_schema(db)
            db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES ('service:dns1','alert-1',1,?,'verified',?)",(self.dispatch,self.now+1))
    def test_positive_review_requires_acknowledgement(self):
        self.assertFalse(self.rows()[0]["eligible_for_positive_review"])
        self.acknowledge()
        self.assertTrue(self.rows()[0]["eligible_for_positive_review"])
        with sqlite3.connect(self.f.db) as db:
            db.execute("UPDATE recovery_reservation_history SET dispatch=?",("b"*64,))
        self.assertFalse(self.rows()[0]["eligible_for_positive_review"])
    def test_conflicting_outcome_invalidates_positive_review(self):
        self.acknowledge()
        with sqlite3.connect(self.f.db) as db:
            db.execute("INSERT INTO resolver_outcomes VALUES ('alert-1',1,'fp-1','escalated',1,?,'conflict',?)",(self.dispatch,self.now))
        self.assertFalse(any(row["eligible_for_positive_review"] for row in self.rows()))
    def test_recurrence_preserves_episode_counts(self):
        with sqlite3.connect(self.f.db) as db:
            db.execute("INSERT INTO resolver_episodes VALUES ('alert-1',2,'fp-1',?,?,'escalated')",(self.now+1,self.now+20))
        stats=self.env["resolver_recurrence"]("fp-1")
        self.assertEqual((stats["occurrences"],stats["resolved"],stats["escalated"],stats["mean_recovery_seconds"]),(2,1,1,120))
    def test_export_has_one_key_epoch_and_valid_manifest(self):
        self.acknowledge()
        loader=Mock(return_value=b"k"*32)
        self.env.update(training_export_key=loader,training_private_row=training_private_row,training_export_manifest=training_export_manifest)
        destination=self.f.base/"training.jsonl"
        self.env["resolver_export_file"](destination)
        loader.assert_called_once()
        data=destination.read_bytes()
        with destination.open("rb") as stream:
            self.assertEqual(validate_training_manifest(stream)["row_count"],1)
        for secret in (b"private detail",b"fp-1",b"alert-1",b"service:dns1",self.dispatch.encode()):
            self.assertNotIn(secret,data)
        self.assertEqual(destination.stat().st_mode&0o077,0)
    def test_failed_export_never_publishes_partial_file(self):
        self.env.update(training_export_key=lambda:b"k"*32,training_private_row=Mock(side_effect=ValueError("invalid row")),training_export_manifest=training_export_manifest)
        destination=self.f.base/"failed.jsonl"
        with self.assertRaises(ValueError):
            self.env["resolver_export_file"](destination)
        self.assertFalse(destination.exists())
        self.assertEqual(list(self.f.base.glob(".training-export-*")),[])
