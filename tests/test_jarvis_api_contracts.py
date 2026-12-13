from __future__ import annotations

import unittest

from resolver.domain.contracts.jarvis_api import (
    capacity_predictions_payload,
    hybrid_ai_safety_guard,
)


class JarvisApiContractTests(unittest.TestCase):
    def test_capacity_predictions_never_invent_rows(self):
        self.assertEqual(capacity_predictions_payload(None), {"forecasts": []})
        self.assertEqual(capacity_predictions_payload([]), {"forecasts": []})
        self.assertEqual(
            capacity_predictions_payload([{"title": "", "forecast": {"status": "observed"}}]),
            {"forecasts": []},
        )

    def test_capacity_predictions_normalize(self):
        payload = capacity_predictions_payload(
            [
                {
                    "name": "QNAP volume growth",
                    "resource": "qnap-volume1",
                    "forecast": {"status": "projected_threshold"},
                    "confidence": "0.71",
                    "evidence": "trend",
                }
            ]
        )
        self.assertEqual(payload["forecasts"][0]["title"], "QNAP volume growth")
        self.assertEqual(payload["forecasts"][0]["confidence"], 0.71)

    def test_hybrid_ai_never_bypasses_safety(self):
        snap = hybrid_ai_safety_guard({"safety": {"execution_bypass": True}})
        self.assertFalse(snap["safety"]["execution_bypass"])


if __name__ == "__main__":
    unittest.main()
