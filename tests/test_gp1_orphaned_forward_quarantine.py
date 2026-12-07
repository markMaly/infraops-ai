import sqlite3
import unittest

from resolver.executor_guard import forward_recovery_quarantine


class OrphanedForwardQuarantineTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE forward_step_tokens(sequence_id TEXT,step INTEGER,dispatch TEXT)")

    def test_empty_ledger_without_sequences_does_not_quarantine(self):
        self.assertFalse(forward_recovery_quarantine(self.db))

    def test_missing_sequence_table_with_token_quarantines(self):
        self.db.execute("INSERT INTO forward_step_tokens VALUES ('lost',1,'dispatch')")
        before = self.db.total_changes
        self.assertTrue(forward_recovery_quarantine(self.db))
        self.assertEqual(self.db.total_changes, before)

    def test_orphan_token_with_existing_sequence_table_quarantines(self):
        self.db.execute("CREATE TABLE recovery_sequences(id TEXT PRIMARY KEY,state TEXT)")
        self.db.execute("INSERT INTO recovery_sequences VALUES ('other','completed')")
        self.db.execute("INSERT INTO forward_step_tokens VALUES ('lost',1,'dispatch')")
        self.assertTrue(forward_recovery_quarantine(self.db))
        self.assertTrue(forward_recovery_quarantine(self.db,exclude_sequence="lost"))

    def test_completed_matching_sequence_preserves_existing_behavior(self):
        self.db.execute("CREATE TABLE recovery_sequences(id TEXT PRIMARY KEY,state TEXT)")
        self.db.execute("INSERT INTO recovery_sequences VALUES ('owned','completed')")
        self.db.execute("INSERT INTO forward_step_tokens VALUES ('owned',1,'dispatch')")
        self.assertFalse(forward_recovery_quarantine(self.db))
