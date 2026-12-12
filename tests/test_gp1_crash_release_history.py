import sqlite3
import unittest

from resolver.recovery_orchestration import (
    recovery_reservation_schema, release_undispatched_reservations,
)


class CrashReleaseHistoryTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        recovery_reservation_schema(self.db)
        self.db.executescript("""
            CREATE TABLE resolver_cases(id TEXT,generation INTEGER,phase TEXT,attempts INTEGER,operation TEXT,attempt_at REAL,detail TEXT,fingerprint TEXT);
            CREATE TABLE repair_plans(incident TEXT,generation INTEGER,stage TEXT);
            CREATE TABLE repair_plan_events(incident TEXT,generation INTEGER,stage TEXT);
            CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,ended REAL,outcome TEXT);
            CREATE TABLE incidents(id TEXT,state TEXT,updated REAL);
            CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,detail TEXT,created REAL);
            INSERT INTO resolver_cases VALUES ('case',1,'resolving',0,NULL,NULL,'','fp');
            INSERT INTO repair_plans VALUES ('case',1,'reserve');
            INSERT INTO repair_plan_events VALUES ('case',1,'reserve');
            INSERT INTO resolver_episodes VALUES ('case',1,NULL,NULL);
            INSERT INTO incidents VALUES ('case','queued',100);
            INSERT INTO recovery_reservations VALUES ('service:one','case',1,'dispatch',100,'pre_dispatch');
        """)
        self.db.execute("BEGIN")

    def history(self, target="service:one", incident="case", generation=1, state="pre_dispatch"):
        self.db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,'dispatch',?,100)",
                        (target,incident,generation,state))

    def assert_retained(self):
        before = self.db.total_changes
        self.assertEqual(release_undispatched_reservations(self.db,200),0)
        self.assertEqual(self.db.total_changes,before)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM recovery_reservations").fetchone()[0],1)

    def test_missing_history_retains_reservation(self):
        self.assert_retained()

    def test_null_history_state_retains_reservation(self):
        self.history()
        self.history(state=None)
        self.assert_retained()

    def test_conflicting_identity_retains_reservation(self):
        self.history()
        self.history(generation=2)
        self.assert_retained()

    def test_unknown_plan_event_retains_reservation(self):
        self.history()
        self.db.execute("INSERT INTO repair_plan_events VALUES ('case',1,NULL)")
        self.assert_retained()

    def test_exact_pre_dispatch_history_permits_release(self):
        self.history()
        self.assertEqual(release_undispatched_reservations(self.db,200),1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM recovery_reservations").fetchone()[0],0)
        self.assertEqual(self.db.execute("SELECT state FROM recovery_reservation_history ORDER BY seq DESC LIMIT 1").fetchone()[0],"released_undispatched")
        self.assertEqual(self.db.execute("SELECT phase FROM resolver_cases").fetchone()[0],"escalated")
