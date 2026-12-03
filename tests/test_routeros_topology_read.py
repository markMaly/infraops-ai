import unittest
from resolver.routeros_topology_read import topology_parse

class TopologyProjectionTests(unittest.TestCase):
    def test_only_allowlisted_neighbor_fields(self):
        rows=topology_parse("neighbors",'0 interface=ether1 identity=core mac-address=AA:BB:CC:DD:EE:FF discovered-by=lldp secret=hidden')
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["identity"],"core")
        self.assertNotIn("secret",rows[0])
    def test_invalid_mac_and_unstructured_output(self):
        self.assertEqual(topology_parse("arp","0 address=192.168.7.1 mac-address=invalid"),[])
        self.assertEqual(topology_parse("fdb","unknown response"),[])
    def test_large_response_rejected(self):
        with self.assertRaises(ValueError):
            topology_parse("arp","x"*262145)
