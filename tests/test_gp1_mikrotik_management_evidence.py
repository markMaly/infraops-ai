import unittest

from resolver.mikrotik_management_path import gate_network_modification


class ManagementEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.enrollment=[dict(executor_id="executor",management_device="core",
                              depends_on=[dict(kind="interface",name="uplink")],
                              oob_path=False)]
        self.change=dict(executor_id="executor",target_kind="interface",target_name="uplink")
        self.status=dict(graph_complete=True,graph_fresh=True)

    def evaluate(self, **evidence):
        return gate_network_modification(self.enrollment,self.change,{**self.status,**evidence})

    def test_numeric_flags_are_invalid(self):
        for value in (0,1,0.0,1.0,"true","false"):
            with self.subTest(value=value):
                result=self.evaluate(independent_recovery=value,independent_path_verified=True)
                self.assertFalse(result["allowed"])
                self.assertFalse(result["independent_recovery"])
                self.assertEqual(result["reason"],"independent_recovery_unverified")

    def test_unverified_independence_is_not_reported_as_available(self):
        result=self.evaluate(independent_recovery=True)
        self.assertFalse(result["allowed"])
        self.assertFalse(result["independent_recovery"])

    def test_verified_independence_remains_advisory(self):
        result=self.evaluate(independent_recovery=True,independent_path_verified=True)
        self.assertTrue(result["allowed"])
        self.assertTrue(result["independent_recovery"])
        self.assertFalse(result["automatic_write"])
        self.assertEqual(result["authority"],"none")

    def test_stale_graph_denies_even_verified_independence(self):
        self.assertFalse(self.evaluate(graph_fresh=False,independent_recovery=True,
                                       independent_path_verified=True)["allowed"])

    def test_no_independent_path_blocks_uplink_change(self):
        self.assertFalse(self.evaluate(independent_recovery=False)["allowed"])
