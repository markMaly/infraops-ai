import unittest

from resolver.mikrotik_config_drift_recovery import evaluate_config_drift


class DriftIdentityTests(unittest.TestCase):
    def spec(self, device, property_id="ether5", kind="interface"):
        return dict(device=device, property_id=property_id, kind=kind,
                    reversible=True, fenced=True, accepted=True)

    def test_colliding_properties_cannot_propose_restore(self):
        result=evaluate_config_drift(
            [self.spec("crs310-server"),self.spec("crs310-living")],
            {"ether5":"disabled"},{"ether5":"enabled"})
        self.assertEqual(result["repairs"],[])
        self.assertEqual(len(result["blocked"]),2)
        for item in result["blocked"]:
            self.assertEqual(item["reason"],"ambiguous_device_evidence")
            self.assertFalse(item["automatic_restore"])
            self.assertEqual(item["authority"],"none")
        self.assertFalse(result["automatic_write"])

    def test_unique_property_remains_advisory_candidate(self):
        result=evaluate_config_drift(
            [self.spec("crs310-server")],
            {"ether5":"disabled"},{"ether5":"enabled"})
        self.assertEqual(len(result["repairs"]),1)
        self.assertFalse(result["automatic_write"])
        self.assertFalse(result["full_config_overwrite"])

    def test_high_impact_property_requires_approval(self):
        result=evaluate_config_drift(
            [self.spec("core","rule1","firewall_rule")],
            {"rule1":"disabled"},{"rule1":"enabled"})
        self.assertEqual(result["repairs"],[])
        self.assertEqual(result["blocked"][0]["reason"],"change_approval_required")

    def test_ambiguous_properties_block_even_with_equal_values(self):
        result=evaluate_config_drift(
            [self.spec("a"),self.spec("b")],{"ether5":True},{"ether5":True})
        self.assertEqual(len(result["blocked"]),2)
        self.assertEqual(result["repairs"],[])
