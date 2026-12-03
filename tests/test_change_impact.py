import unittest
from resolver.change_impact import change_impact,impact_policy_gate

class ImpactTests(unittest.TestCase):
    def test_transitive_blast_radius_and_protected_targets(self):
        graph={"switch":["core"],"dns":["switch"],"qnap":["switch"],"management":["core"]}
        result=change_impact("core",graph,["dns"],["management"],"connectivity")
        self.assertEqual(result["affected"],["core","dns","management","qnap","switch"])
        self.assertEqual(result["risk"],"critical")
        self.assertFalse(impact_policy_gate(result,True))
    def test_known_leaf_requires_live_management_proof(self):
        result=change_impact("dns",{"dns":["switch"]},[],[],"service")
        self.assertEqual(result["risk"],"limited")
        self.assertFalse(impact_policy_gate(result,False))
        self.assertTrue(impact_policy_gate(result,True))
        self.assertEqual(result["authority"],"none")
    def test_missing_inventory_fails_closed(self):
        result=change_impact("unknown",{},[],[],"service")
        self.assertEqual(result["risk"],"unknown")
        self.assertFalse(impact_policy_gate(result,True))
    def test_invalid_or_cyclic_graph(self):
        for graph in ({"a":["b"],"b":["a"]},{"a":["a"]},{"a":"b"}):
            with self.subTest(graph=graph),self.assertRaises(ValueError):
                change_impact("a",graph,[],[],"service")
