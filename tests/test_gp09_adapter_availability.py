import unittest

from resolver.smarthome_integration_health import classify_integration_health


class AdapterAvailabilityTests(unittest.TestCase):
    def setUp(self):
        self.observation = {
            "integration": "fibaro",
            "device": "hc3",
            "authentication": True,
            "api_connectivity": True,
            "data_freshness_seconds": 10,
            "devices": [{"reachable": True}],
        }

    def classify(self, **overrides):
        result = classify_integration_health({**self.observation, **overrides})
        self.assertEqual(result["authority"], "none")
        self.assertFalse(result["automatic_repair"])
        return result

    def test_invalid_freshness_never_healthy(self):
        for freshness in (None, -1, True, "10", float("nan"), float("inf")):
            with self.subTest(freshness=freshness):
                self.assertEqual(self.classify(data_freshness_seconds=freshness)["status"], "unknown")

    def test_missing_device_evidence_never_healthy(self):
        for devices in (None, [], [{}], [{"reachable": True}, {}], [{"reachable": 1}]):
            with self.subTest(devices=devices):
                self.assertEqual(self.classify(devices=devices)["status"], "unknown")

    def test_known_failures_and_healthy_status(self):
        for changes, expected in (
            ({}, "healthy"),
            ({"data_freshness_seconds": 901}, "integration_degraded"),
            ({"authentication": False}, "integration_failed"),
            ({"api_connectivity": False}, "integration_failed"),
            ({"devices": [{"reachable": False}]}, "device_failures"),
        ):
            with self.subTest(changes=changes):
                self.assertEqual(self.classify(**changes)["status"], expected)
