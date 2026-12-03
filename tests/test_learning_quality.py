import tempfile
import sqlite3
import unittest
from pathlib import Path
from resolver.learning_quality import learning_quality,learning_curated_outcomes,learning_review_summary

class LearningQualityTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        with sqlite3.connect(self.db) as c:
            c.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,fingerprint TEXT,started REAL,ended REAL,outcome TEXT)")
            c.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,operation TEXT,attempts INTEGER,created REAL)")
    def episode(self,i,outcome="verified_repair",terminal="resolved",operation="op",attempts=1):
        with sqlite3.connect(self.db) as c:
            c.execute("INSERT INTO resolver_episodes VALUES (?,1,'private-fingerprint',900,950,?)",(i,terminal))
            c.execute("INSERT INTO resolver_outcomes VALUES (?,1,'private-fingerprint',?,?,?,950)",(i,outcome,operation,attempts))
    def test_two_terminal_verified(self):
        self.episode("one")
        self.episode("two")
        self.assertTrue(learning_quality(self.db,"private-fingerprint",1000)["allow_fast_path"])
    def test_escalation_dominates(self):
        self.episode("one")
        self.episode("two")
        with sqlite3.connect(self.db) as c:
            c.execute("INSERT INTO resolver_outcomes VALUES ('two',1,'private-fingerprint','escalated','op',1,960)")
        q=learning_quality(self.db,"private-fingerprint",1000)
        self.assertFalse(q["allow_fast_path"])
        self.assertTrue(q["recent_conflict"])
        self.assertEqual(len(learning_curated_outcomes(self.db)),2)
        self.assertEqual(learning_review_summary(self.db)["labels"]["negative_or_ambiguous"],1)
    def test_unfinished_not_positive(self):
        self.episode("one")
        self.episode("two",terminal=None)
        self.assertFalse(learning_quality(self.db,"private-fingerprint",1000)["allow_fast_path"])
        self.assertEqual(len(learning_curated_outcomes(self.db)),1)
    def test_spontaneous_not_a_repair(self):
        self.episode("one","observed_recovery",operation=None,attempts=0)
        row=learning_curated_outcomes(self.db)[0]
        self.assertEqual(row["label"],"spontaneous_recovery")
        self.assertNotIn("private-fingerprint",str(row))
        self.assertFalse(learning_review_summary(self.db)["training_ready"])
    def test_multiple_attempts_not_fast_path(self):
        self.episode("one")
        self.episode("two",attempts=2)
        self.assertFalse(learning_quality(self.db,"private-fingerprint",1000)["allow_fast_path"])
    def test_superseded_negative(self):
        self.episode("one",terminal="superseded")
        self.assertEqual(learning_curated_outcomes(self.db)[0]["label"],"negative_or_ambiguous")
