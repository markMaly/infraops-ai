import sqlite3
import unittest
from resolver.candidate_recovery_coordination import conflict


class CandidateCoordinationTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("BEGIN IMMEDIATE")

    def test_empty_ledger(self):
        for kind in ("dns","poe","port"):
            self.assertFalse(conflict(self.db,kind))

    def test_global_reservations(self):
        for table in ("recovery_reservations","recovery_multi_gate","cross_site_coordination_claims"):
            with self.subTest(table=table):
                self.db.execute("CREATE TABLE "+table+"(id TEXT)")
                self.db.execute("INSERT INTO "+table+" VALUES ('active')")
                for kind in ("dns","poe","port"):
                    self.assertTrue(conflict(self.db,kind))
                self.db.execute("DROP TABLE "+table)

    def test_dns_blocks_physical_candidates(self):
        self.db.execute("CREATE TABLE dns_recovery_reservation(slot INTEGER)")
        self.db.execute("INSERT INTO dns_recovery_reservation VALUES (1)")
        self.assertTrue(conflict(self.db,"poe"))
        self.assertTrue(conflict(self.db,"port"))

    def test_physical_blocks_dns(self):
        for kind in ("poe","port"):
            table=kind+"_execution_claims"
            self.db.execute("CREATE TABLE "+table+"(state TEXT)")
            for state in ("claimed","executing","uncertain",None):
                self.db.execute("INSERT INTO "+table+" VALUES (?)",(state,))
                self.assertTrue(conflict(self.db,"dns"))
                self.db.execute("DELETE FROM "+table)
            self.db.execute("INSERT INTO "+table+" VALUES ('verified')")
            self.assertFalse(conflict(self.db,"dns"))
            self.db.execute("DROP TABLE "+table)

    def test_forward_sequence(self):
        self.db.execute("CREATE TABLE recovery_sequences(id TEXT,state TEXT)")
        self.db.execute("INSERT INTO recovery_sequences VALUES ('seq','claimed')")
        for kind in ("dns","poe","port"):
            self.assertTrue(conflict(self.db,kind))

    def test_malformed_schema_and_missing_transaction(self):
        self.db.execute("CREATE VIEW recovery_reservations AS SELECT 1")
        self.assertTrue(conflict(self.db,"dns"))
        self.db.execute("DROP VIEW recovery_reservations")
        self.db.commit()
        self.assertTrue(conflict(self.db,"dns"))
