import tempfile
import unittest
from pathlib import Path
from resolver.topology_memory import TopologyMemory

class TopologyTests(unittest.TestCase):
    def test_persistence_and_no_inferred_links(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"topology.db"
            memory=TopologyMemory(db)
            memory.record("switch","neighbor","router","lldp")
            self.assertEqual(TopologyMemory(db).recent("switch")[0]["peer"],"router")
            self.assertEqual(memory.recent("router"),[])
            with self.assertRaises(ValueError):
                memory.record("switch","neighbor","router","model")
