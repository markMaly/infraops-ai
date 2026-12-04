import unittest
from resolver.topology_graph import build_topology_graph

class GraphTests(unittest.TestCase):
    def test_reciprocal_and_stale(self):
        rows=[("core","neighbor","switch","lldp",990),("switch","neighbor","core","cdp",995),("core","neighbor","old","lldp",10),("port","mac_on_port","aa:bb:cc:dd:ee:ff","fdb",998)]
        result=build_topology_graph(rows,1000,100)
        self.assertEqual(len(result["edges"]),2)
        neighbor=next(e for e in result["edges"] if e["kind"]=="neighbor")
        self.assertEqual(neighbor["confidence"],"reciprocal")
        self.assertNotIn("old",result["nodes"])
        self.assertFalse(result["dependency_inference"])
    def test_protocol_agreement_is_not_reciprocity(self):
        rows=[("core","neighbor","switch","lldp",990),("core","neighbor","switch","cdp",990)]
        self.assertEqual(build_topology_graph(rows,1000)["edges"][0]["confidence"],"single_sided")


    def test_alias_mapping_and_unknown_peer(self):
        rows=[("core","neighbor","SW-LIVING","lldp",990),("living","neighbor","CCR-CORE","lldp",995),("core","neighbor","living","lldp",998)]
        result=build_topology_graph(rows,1000,identity_map={"SW-LIVING":"living","CCR-CORE":"core"})
        self.assertEqual(len(result["edges"]),2)
        self.assertTrue(any(e["confidence"]=="reciprocal" for e in result["edges"]))
        self.assertIn("unresolved:living",result["nodes"])

    def test_stale_duplicate_and_alias_collision_not_mapped(self):
        import sqlite3
        import tempfile
        from pathlib import Path
        from resolver.topology_graph import topology_identity_map
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE topology_device_identities(alias TEXT PRIMARY KEY,identity TEXT,observed REAL)")
                c.executemany("INSERT INTO topology_device_identities VALUES (?,?,?)",[("core","CCR",990),("a","duplicate",990),("b","duplicate",995),("old","OLD",1),("collision","core",990)])
            self.assertEqual(topology_identity_map(db,1000,100),{"CCR":"core"})
