import unittest
from resolver.change_impact import change_impact,impact_policy_gate,enrolled_write_impact_gate,dependency_edge_kinds

class ImpactTests(unittest.TestCase):
    def test_transitive_blast_radius_and_protected_targets(self):
        graph={"switch":["core"],"dns":["switch"],"qnap":["switch"],"management":["core"]}
        result=change_impact("core",graph,["dns"],["management"],"connectivity")
        self.assertEqual(result["affected"],["core","dns","management","qnap","switch"])
        self.assertEqual(result["risk"],"critical")
        self.assertGreaterEqual(result["cascading_depth"],1)
        self.assertEqual(result["expected_downtime_class"],"extended")
        self.assertFalse(impact_policy_gate(result,True))
    def test_known_leaf_requires_live_management_proof(self):
        result=change_impact("dns",{"dns":["switch"]},[],[],"service")
        self.assertEqual(result["risk"],"limited")
        self.assertFalse(impact_policy_gate(result,False))
        self.assertTrue(impact_policy_gate(result,True))
        self.assertEqual(result["authority"],"none")
        self.assertTrue(enrolled_write_impact_gate("dns",{"dns":["switch"]},[],[],"service",True))
    def test_recovery_and_monitoring_inventories(self):
        result=change_impact("core",{"leaf":["core"]},[],[],"service",monitoring=["leaf"],recovery=["leaf"])
        self.assertEqual(result["monitoring_affected"],["leaf"])
        self.assertEqual(result["recovery_capability_affected"],["leaf"])
        self.assertEqual(result["risk"],"critical")
        self.assertFalse(impact_policy_gate(result,True))
    def test_typed_dependency_edges(self):
        edges=dependency_edge_kinds({"dns":["switch"]},{"dns":{"switch":"network"}})
        self.assertEqual(edges,[{"source":"switch","target":"dns","kind":"network"}])
        with self.assertRaises(ValueError):
            dependency_edge_kinds({"dns":["switch"]},{"dns":{"switch":"bogus"}})
    def test_missing_inventory_fails_closed(self):
        result=change_impact("unknown",{},[],[],"service")
        self.assertEqual(result["risk"],"unknown")
        self.assertFalse(impact_policy_gate(result,True))
    def test_invalid_or_cyclic_graph(self):
        for graph in ({"a":["b"],"b":["a"]},{"a":["a"]},{"a":"b"}):
            with self.subTest(graph=graph),self.assertRaises(ValueError):
                change_impact("a",graph,[],[],"service")

    def test_redundancy_requires_fresh_alternate_and_keeps_authorization_conservative(self):
        from resolver.change_impact import redundant_change_impact
        groups={"wan":[{"members":["starlink","5g"],"minimum":1}]}
        graph={"client":["wan"]}
        def run(health):
            return redundant_change_impact("starlink",graph,["client"],[],"connectivity",groups,health,100)
        result=run({"5g":{"status":"healthy","sample_time":99}})
        self.assertEqual(result["simulated_affected"],["starlink"])
        self.assertEqual(result["redundancy_preserved"],["client","wan"])
        self.assertEqual(result["risk"],"critical")
        self.assertFalse(impact_policy_gate(result,True))
        for evidence in ({},{"5g":{"status":"healthy","sample_time":30}},{"5g":{"status":"unknown","sample_time":99}}):
            self.assertEqual(run(evidence)["simulated_affected"],["client","starlink","wan"])
    def test_shared_dependency_and_quorum(self):
        from resolver.change_impact import redundant_change_impact
        graph={"a":["core"],"b":["core"]}
        groups={"service":[{"members":["a","b","c"],"minimum":2}]}
        health={n:{"status":"healthy","sample_time":99} for n in ("a","b","c")}
        result=redundant_change_impact("core",graph,[],[],"service",groups,health,100)
        self.assertIn("service",result["simulated_affected"])
    def test_invalid_redundancy(self):
        from resolver.change_impact import redundancy_enrollment
        for graph,groups in [({"a":["b"]},{"b":[{"members":["a","c"],"minimum":1}]}),({"a":["b"]},{"a":[{"members":["b","c"],"minimum":1}]}),({},{"a":[{"members":["b","b"],"minimum":1}]})]:
            with self.assertRaises(ValueError):
                redundancy_enrollment(graph,groups)
