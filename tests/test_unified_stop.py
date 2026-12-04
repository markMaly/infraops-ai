import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from resolver.executor_guard import unified_agent_stop_active,unified_executor_stop_active

class UnifiedStopTests(unittest.TestCase):
    def test_database_gate_fail_closed_and_live_changes(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"agent.sqlite"
            self.assertTrue(unified_agent_stop_active(db))
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY,data TEXT)")
            db.chmod(0o600)
            self.assertTrue(unified_agent_stop_active(db))
            for value,expected in [(False,False),(True,True),(0,True),(None,True),("false",True)]:
                with sqlite3.connect(db) as c:
                    c.execute("INSERT OR REPLACE INTO resolver_settings VALUES (1,?)",(json.dumps({"emergency_stop":value}),))
                self.assertEqual(unified_agent_stop_active(db),expected)
            with sqlite3.connect(db) as c:
                c.execute("UPDATE resolver_settings SET data='invalid'")
            self.assertTrue(unified_agent_stop_active(db))
            link=Path(d)/"link"
            link.symlink_to(db)
            self.assertTrue(unified_agent_stop_active(link))
            self.assertTrue(unified_agent_stop_active("relative.sqlite"))
    def test_local_stop_always_wins(self):
        for local,agent,expected in [(True,False,True),(False,True,True),(False,False,False)]:
            with patch("resolver.executor_guard.executor_stop_active",return_value=local),patch("resolver.executor_guard.unified_agent_stop_active",return_value=agent):
                self.assertEqual(unified_executor_stop_active(),expected)
    def test_missing_enrollment_blocks(self):
        with patch.dict("os.environ",{"INFRAOPS_AGENT_STOP_DATABASE":""}):
            self.assertTrue(unified_agent_stop_active())

    def test_untrusted_database_and_sidecar_deny_permission(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"agent.sqlite"
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY,data TEXT)")
                c.execute("INSERT INTO resolver_settings VALUES (1,?)",(json.dumps({"emergency_stop":False}),))
            db.chmod(0o600)
            self.assertFalse(unified_agent_stop_active(db))
            db.chmod(0o644)
            self.assertTrue(unified_agent_stop_active(db))
            db.chmod(0o600)
            sidecar=Path(str(db)+"-wal")
            sidecar.symlink_to(db)
            self.assertTrue(unified_agent_stop_active(db))
            sidecar.unlink()
            with patch.dict("os.environ",{"INFRAOPS_AGENT_DATABASE_UID":"invalid"}):
                self.assertTrue(unified_agent_stop_active(db))
