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


    def test_epoch_rejects_older_peer_identity_and_legacy_evidence(self):
        import sqlite3
        import tempfile
        from pathlib import Path
        from resolver.topology_graph import topology_epoch_resolver
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE topology_device_identities(alias TEXT PRIMARY KEY,identity TEXT,observed REAL)")
                c.executemany("INSERT INTO topology_device_identities VALUES (?,?,?)",[("core","CCR",990),("living","SW",995)])
            self.assertIsNone(topology_epoch_resolver(db,1000)("core","SW",980))
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE topology_identity_epochs(alias TEXT PRIMARY KEY,identity TEXT,first_seen REAL,last_seen REAL)")
                c.executemany("INSERT INTO topology_identity_epochs VALUES (?,?,?,?)",[("core","CCR",900,990),("living","SW",950,995)])
            resolve=topology_epoch_resolver(db,1000)
            self.assertIsNone(resolve("core","SW",940))
            self.assertEqual(resolve("core","SW",980),"living")
            self.assertIsNone(resolve("core","SW",994))
            graph=build_topology_graph([("core","neighbor","SW","lldp",940),("living","neighbor","CCR","lldp",980)],1000,epoch_resolver=resolve)
            self.assertFalse(any(e["confidence"]=="reciprocal" for e in graph["edges"]))
