import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from resolver.digital_twin import digital_twin_snapshot,simulate_twin_change
from resolver.topology_memory import TopologyMemory

class TwinTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        TopologyMemory(self.db).record("core","neighbor","switch","lldp")
        env=patch.dict(os.environ,{"INFRAOPS_DEPENDENCIES":json.dumps({"dns":["switch"],"switch":["core"]}),"INFRAOPS_CRITICAL_DEVICES":'["dns"]',"INFRAOPS_MANAGEMENT_DEVICES":'["core"]',"INFRAOPS_ALERT_DEVICE_MAP":'{"dns-instance":"dns"}'})
        env.start()
        self.addCleanup(env.stop)
    def test_observed_and_enrolled_links_are_separate(self):
        result=digital_twin_snapshot(self.db)
        self.assertEqual(len(result["edges"]),1)
        self.assertEqual(result["edges"][0]["confidence"],"single_sided")
        self.assertEqual(len(result["dependencies"]),2)
        self.assertEqual(result["authority"],"none")
    def test_simulation_has_no_write(self):
        result=simulate_twin_change("core","connectivity")
        self.assertEqual(result["affected"],["core","dns","switch"])
        self.assertEqual(result["risk"],"critical")
        self.assertTrue(result["simulation_only"])
        self.assertEqual(simulate_twin_change("unknown","service")["risk"],"unknown")
    def test_firing_alerts_mapped_only_to_enrolled_identity(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE resolver_cases(id TEXT,phase TEXT,grafana TEXT)")
            db.execute("CREATE TABLE incidents(id TEXT,event TEXT)")
            db.execute("INSERT INTO resolver_cases VALUES ('a','diagnosing','firing')")
            db.execute("INSERT INTO incidents VALUES ('a',?)",(json.dumps({"labels":{"instance":"dns-instance"}}),))
        self.assertEqual(digital_twin_snapshot(self.db)["active_alerts"],{"dns":1})
    def test_invalid_dependency_configuration(self):
        with patch.dict(os.environ,{"INFRAOPS_DEPENDENCIES":'{"a":["b"],"b":["a"]}'}):
            self.assertEqual(digital_twin_snapshot(self.db)["dependency_status"],"invalid")
            with self.assertRaises(ValueError):
                simulate_twin_change("a","service")

    def test_dependency_history_is_versioned_and_advisory(self):
        from resolver.digital_twin import dependency_memory_record,dependency_memory_history
        self.assertTrue(dependency_memory_record(self.db,{"dns":["switch","core"]},["dns"],["core"],100))
        self.assertFalse(dependency_memory_record(self.db,{"dns":["core","switch","core"]},["dns"],["core"],200))
        self.assertTrue(dependency_memory_record(self.db,{},[],[],300))
        self.assertFalse(dependency_memory_record(self.db,{"dns":["switch"]},[],[],250))
        rows=dependency_memory_history(self.db)
        self.assertEqual(len(rows),2)
        self.assertEqual(rows[1]["last_seen"],200)
        self.assertEqual(rows[0]["enrollment"]["dependencies"],{})
        self.assertEqual(rows[1]["authority"],"none")
    def test_invalid_revision_does_not_replace_valid_history(self):
        from resolver.digital_twin import dependency_memory_record,dependency_memory_history
        dependency_memory_record(self.db,{"dns":["core"]},[],[],100)
        with self.assertRaises(ValueError):
            dependency_memory_record(self.db,{"a":["b"],"b":["a"]},[],[],200)
        self.assertEqual(len(dependency_memory_history(self.db)),1)
