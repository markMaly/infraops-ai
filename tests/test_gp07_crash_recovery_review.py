import sqlite3
import unittest
from resolver.crash_recovery_review import review


class CrashRecoveryReviewTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE resolver_cases(id TEXT,generation INTEGER,phase TEXT)")
        self.db.execute("CREATE TABLE recovery_reservations(incident TEXT,generation INTEGER)")
        self.db.execute("BEGIN")

    def assess(self):
        before=self.db.total_changes
        result=review(self.db)
        self.assertEqual(self.db.total_changes,before)
        self.assertFalse(result["production_authorized"])
        self.assertFalse(result["release_authorized"])
        self.assertFalse(result["replay_authorized"])
        return result

    def test_empty(self):
        self.assertEqual(self.assess()["status"],"NO_LOCAL_PENDING_OBSERVED")

    def test_orphaned_generation(self):
        self.db.execute("INSERT INTO resolver_cases VALUES ('case1',2,'resolved')")
        self.db.execute("INSERT INTO recovery_reservations VALUES ('case1',1)")
        result=self.assess()
        self.assertEqual(result["status"],"REVIEW_REQUIRED")
        self.assertEqual(result["counts"]["orphaned_reservations"],1)

    def test_interrupted_physical_and_dns(self):
        self.db.execute("CREATE TABLE poe_execution_claims(state TEXT)")
        self.db.execute("INSERT INTO poe_execution_claims VALUES ('executing'),(NULL),('verified')")
        self.db.execute("CREATE TABLE dns_recovery_reservation(slot INTEGER)")
        self.db.execute("INSERT INTO dns_recovery_reservation VALUES (1)")
        result=self.assess()
        self.assertEqual(result["counts"]["poe"],2)
        self.assertEqual(result["counts"]["dns"],1)
        self.assertEqual(result["status"],"REVIEW_REQUIRED")

    def test_jira_and_interrupted_worker(self):
        self.db.execute("CREATE TABLE jira_delivery(state TEXT)")
        self.db.execute("INSERT INTO jira_delivery VALUES ('uncertain'),('claimed')")
        self.db.execute("INSERT INTO resolver_cases VALUES ('case1',1,'dispatching')")
        result=self.assess()
        self.assertEqual(result["counts"]["jira_delivery"],2)
        self.assertEqual(result["counts"]["incident_stages"],1)

    def test_forward_quarantine(self):
        self.db.execute("CREATE TABLE recovery_sequences(id TEXT,state TEXT)")
        self.db.execute("INSERT INTO recovery_sequences VALUES ('seq','claimed')")
        self.assertEqual(self.assess()["counts"]["forward_quarantine"],1)

    def test_malformed_schema(self):
        self.db.execute("CREATE VIEW dns_recovery_reservation AS SELECT 1")
        self.assertEqual(self.assess()["status"],"UNVERIFIED")

    def test_transaction_required(self):
        self.db.commit()
        self.assertEqual(self.assess()["status"],"UNVERIFIED")
