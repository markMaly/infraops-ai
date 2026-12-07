import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from resolver.executor_guard import executor_dispatch_fence


class ExecutorGenerationFenceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"agent.db"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY,data TEXT);
                INSERT INTO resolver_settings VALUES (1,'{"emergency_stop":false,"auto_mode":"full"}');
                CREATE TABLE resolver_cases(id TEXT PRIMARY KEY,generation INTEGER,phase TEXT,grafana TEXT,attempts INTEGER,operation TEXT);
                INSERT INTO resolver_cases VALUES ('incident',1,'dispatching','firing',1,NULL);
                CREATE TABLE recovery_reservations(target TEXT PRIMARY KEY,incident TEXT,generation INTEGER,dispatch TEXT UNIQUE,state TEXT);
            """)
            db.execute("INSERT INTO recovery_reservations VALUES ('service:one','incident',1,?,'claimed')",("a"*64,))
        self.path.chmod(0o600)
        trust=patch("resolver.executor_guard.trusted_agent_database",return_value=True)
        trust.start()
        self.addCleanup(trust.stop)

    def admitted(self):
        return executor_dispatch_fence("service:one","a"*64,self.path)

    def insert_other(self,incident,generation,state):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO recovery_reservations VALUES ('docker:two',?,?,?,?)",(incident,generation,"b"*64,state))

    def test_exact_single_claim_is_admitted(self):
        self.assertTrue(self.admitted())

    def test_conflicting_generation_claim_denies_admission(self):
        self.insert_other("incident",1,"quarantined")
        before=self.path.read_bytes()
        self.assertFalse(self.admitted())
        self.assertEqual(self.path.read_bytes(),before)

    def test_unrelated_generation_does_not_trigger_this_fence(self):
        self.insert_other("other-incident",1,"claimed")
        self.assertTrue(self.admitted())

    def test_stale_dispatch_identity_denied(self):
        self.assertFalse(executor_dispatch_fence("service:one","c"*64,self.path))
