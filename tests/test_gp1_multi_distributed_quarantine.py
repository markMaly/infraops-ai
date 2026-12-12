import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from resolver.multi_step_repair import production_multi_dispatch_bound


class MultiDistributedQuarantineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "agent.db"
        self.dispatch = "a" * 64
        self.contract = "b" * 64
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY,data TEXT);
                INSERT INTO resolver_settings VALUES (1,'{"emergency_stop":false,"auto_mode":"safe"}');
                CREATE TABLE resolver_cases(id TEXT,generation INTEGER,phase TEXT,grafana TEXT,operation TEXT,attempts INTEGER);
                INSERT INTO resolver_cases VALUES ('case',1,'dispatching','firing',NULL,1);
                CREATE TABLE resolver_journal(incident TEXT,phase TEXT,data TEXT);
                CREATE TABLE recovery_multi_gate(slot INTEGER,incident TEXT,generation INTEGER,plan_id TEXT);
                CREATE TABLE recovery_reservations(target TEXT);
            """)
            db.execute("INSERT INTO recovery_multi_gate VALUES (1,'case',1,?)",(self.dispatch,))
            db.execute("INSERT INTO resolver_journal VALUES ('case','multi_repair_dispatch',?)",
                       (json.dumps(dict(generation=1,plan_id=self.dispatch,plan="fixture",contract_sha256=self.contract)),))
        env = patch.dict("os.environ",{"INFRAOPS_AGENT_STOP_DATABASE":str(self.path)})
        env.start()
        self.addCleanup(env.stop)
        trust = patch("resolver.multi_step_repair.trusted_agent_database",return_value=True)
        trust.start()
        self.addCleanup(trust.stop)

    def admitted(self):
        return production_multi_dispatch_bound("fixture",self.dispatch,self.contract)

    def test_exact_binding_without_quarantine(self):
        self.assertTrue(self.admitted())

    def test_quarantine_appears_after_initial_admission(self):
        self.assertTrue(self.admitted())
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE cross_site_coordination_claims(state TEXT)")
            db.execute("INSERT INTO cross_site_coordination_claims VALUES ('quarantined')")
        before = self.path.read_bytes()
        self.assertFalse(self.admitted())
        self.assertEqual(self.path.read_bytes(),before)

    def test_physical_claim_blocks_multi_step(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE poe_execution_claims(state TEXT)")
            db.execute("INSERT INTO poe_execution_claims VALUES ('uncertain')")
        self.assertFalse(self.admitted())
