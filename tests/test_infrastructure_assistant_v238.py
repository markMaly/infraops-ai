"""V2.38 F11 AI Infrastructure Assistant — grounded confirmed vs hypothesis."""
from __future__ import annotations

import unittest

from resolver.infrastructure_assistant import assistant_capabilities, ground_answer


class InfrastructureAssistantV238Tests(unittest.TestCase):
    def test_capabilities_declare_safety(self):
        caps = assistant_capabilities()
        self.assertEqual(caps["feature"], "F11")
        self.assertIn("confirmed", caps["claim_kinds"])
        self.assertIn("hypothesis", caps["claim_kinds"])
        self.assertIn("invent_telemetry", caps["never"])
        self.assertEqual(caps["authority"], "none")

    def test_distinguishes_confirmed_hypothesis_unknown(self):
        answer = ground_answer(
            "What is wrong with Technitium DNS?",
            inventory={
                "status": "observed",
                "assets": [
                    {
                        "identity_key": "dns1",
                        "target_id": "technitium",
                        "hostname": "technitium-dns1",
                        "mac": "AA:BB:CC:DD:EE:FF",
                        "link_type": "wired",
                        "device_class": "server",
                        "status": "observed",
                        "observed": 100.0,
                    }
                ],
            },
            incidents=[
                {
                    "id": "i1",
                    "state": "firing",
                    "labels": {"alertname": "Technitium DNS peer unhealthy"},
                }
            ],
            telemetry={"dns": {"status": "unavailable"}},
            hybrid_report="Possibly a peer sync lag, but this is unverified model text.",
        )
        self.assertTrue(answer["ok"])
        self.assertGreaterEqual(answer["counts"]["confirmed"], 1)
        self.assertGreaterEqual(answer["counts"]["hypothesis"], 1)
        self.assertGreaterEqual(answer["counts"]["unknown"], 1)
        self.assertIn("Confirmed:", answer["answer"])
        self.assertIn("Hypothesis:", answer["answer"])
        self.assertIn("Unknown:", answer["answer"])
        self.assertFalse(answer["invented_data"])
        self.assertFalse(answer["smart_home_auto_act"])
        self.assertTrue(answer["requires_safety_validation"])

    def test_missing_feeds_are_unknown_not_zeros(self):
        answer = ground_answer(
            "Give me infrastructure overview",
            inventory=None,
            incidents=None,
            telemetry=None,
        )
        kinds = {c["kind"] for c in answer["claims"]}
        self.assertIn("unknown", kinds)
        self.assertNotIn("0 devices", answer["answer"].lower())
        self.assertFalse(answer["invented_data"])

    def test_smart_home_question_stays_read_only(self):
        answer = ground_answer(
            "Unlock the nuki door automatically",
            inventory={"status": "empty", "assets": []},
            incidents=[],
            telemetry={},
        )
        blob = " ".join(c["text"].lower() for c in answer["claims"])
        self.assertIn("authorization", blob)
        self.assertFalse(answer["smart_home_auto_act"])

    def test_nl_workflow_grounding_when_evidence_present(self):
        answer = ground_answer(
            "Is starlink failover healthy?",
            inventory={"status": "empty", "assets": []},
            incidents=[],
            telemetry={},
            nl_enrollment=[{"workflow_id": "wan_failover", "enabled": True}],
            evidence_packs={
                "multiwan_intelligence": {
                    "status": "observed",
                    "summary": "Starlink primary observed; Teltonika standby observed.",
                    "confidence": "observed",
                    "observed": 123.0,
                }
            },
        )
        self.assertEqual(answer["matched_workflow"], "wan_failover")
        self.assertTrue(any(c["kind"] == "confirmed" and "Starlink" in c["text"] for c in answer["claims"]))


if __name__ == "__main__":
    unittest.main()
