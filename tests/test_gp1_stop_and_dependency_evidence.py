import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from resolver.executor_guard import unified_agent_stop_active
from resolver.recovery_orchestration import dependency_hold


class StopEvidenceTests(unittest.TestCase):
    def test_ambiguous_settings_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"agent.db"
            with closing(sqlite3.connect(path)) as db,db:
                db.execute("CREATE TABLE resolver_settings(id INTEGER,data TEXT)")
                db.execute("INSERT INTO resolver_settings VALUES (1,?)",('{"emergency_stop":false}',))
            with patch("resolver.executor_guard.trusted_agent_database",return_value=True):
                self.assertFalse(unified_agent_stop_active(path))
                with closing(sqlite3.connect(path)) as db,db:
                    db.execute("INSERT INTO resolver_settings VALUES (1,?)",('{"emergency_stop":true}',))
                self.assertTrue(unified_agent_stop_active(path))
                with closing(sqlite3.connect(path)) as db,db:
                    db.execute("DELETE FROM resolver_settings")
                self.assertTrue(unified_agent_stop_active(path))


class DependencyEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.case=dict(phase="resolving",operation=None,attempts=0,grafana="firing",started=100)

    def test_unknown_upstream_holds_then_escalates(self):
        for candidate in ({}, {"phase":"unknown","grafana":"resolved"},
                          {"phase":"resolved","grafana":"firing"}):
            self.assertEqual(dependency_hold(self.case,[candidate],110),30)
            self.assertEqual(dependency_hold(self.case,[candidate],281),-1)

    def test_explicit_resolved_upstream_clears_hold(self):
        for phase in ("resolved","observing"):
            self.assertEqual(dependency_hold(self.case,[dict(phase=phase,grafana="resolved")],110),0)

    def test_malformed_evidence_and_clock_fail_closed(self):
        self.assertEqual(dependency_hold(self.case,[None],110),-1)
        self.assertEqual(dependency_hold(self.case,[{}],90),-1)
        self.assertEqual(dependency_hold(self.case,[{}],float("nan")),-1)
