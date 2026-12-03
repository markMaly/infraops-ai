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
