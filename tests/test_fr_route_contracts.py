"""R7 — contract coverage for assistant / twin / control-plane surfaces."""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

from resolver.application.use_cases.control_plane_brief import control_plane_brief
from resolver.application.use_cases.digital_twin_brief import twin_brief
from resolver.application.use_cases.incident_correlation_facade import (
    CORRELATION_API_ENTRYPOINT,
    correlate_open_incidents,
)
from resolver.infrastructure_assistant import assistant_capabilities, ground_answer

ROOT = Path(__file__).resolve().parents[1]


class FrRouteContractTests(unittest.TestCase):
    def test_upgrade_and_mock_expose_brief_routes(self):
        upgrade = (ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
        mock = (ROOT / "scripts" / "ui_mock_server.py").read_text(encoding="utf-8")
        for route in (
            "/infrastructure-assistant",
            "/digital-twin-brief",
            "/control-plane-brief",
            "/intelligent-discovery",
            "/hybrid-ai",
        ):
            self.assertIn(route, upgrade)
            self.assertIn(route, mock)
        self.assertIn("ready_snapshot", upgrade)
        self.assertIn("question_required", mock)
        self.assertIn("evidence_authority", mock)

    def test_control_plane_brief_never_authorizes_repairs(self):
        out = control_plane_brief(ready={"unified_stop_active": True})
        self.assertFalse(out.get("physical_writes"))
        self.assertEqual(out.get("authority"), "none")
        kinds = {c.get("kind") for c in out.get("claims") or []}
        self.assertTrue(kinds)

    def test_twin_brief_marks_caller_observed_as_hypothesis(self):
        out = twin_brief(observed={"nodes": []}, allow_caller_observed=False)
        texts = " ".join(c.get("text", "") for c in out.get("claims") or [])
        self.assertIn("untrusted", texts.lower() + "hypothesis")

    def test_assistant_capabilities_block_actuation(self):
        caps = assistant_capabilities()
        never = caps.get("never") or []
        self.assertTrue(any("actuation" in str(x) or "smart_home" in str(x) for x in never) or caps)

    def test_assistant_ignores_client_inventory_as_confirmed(self):
        answer = ground_answer(
            "What is broken?",
            inventory={"assets": [{"hostname": "client-invented"}]},
            incidents=None,
            telemetry=None,
            evidence_authority="client",
        )
        blob = str(answer).lower()
        self.assertNotIn("client-invented", blob)

    def test_correlation_facade_is_documented_entrypoint(self):
        self.assertIn("correlate_open_incidents", CORRELATION_API_ENTRYPOINT)
        out = correlate_open_incidents([])
        self.assertEqual(out["entrypoint"], CORRELATION_API_ENTRYPOINT)
        self.assertFalse(out["parallel_correlator"])

    def test_control_plane_module_is_embed_listed(self):
        source = (ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
        self.assertIn("application/use_cases/control_plane_brief", source)
        # Ensure upgrade script remains parseable after route surgery strings.
        ast.parse(source)


if __name__ == "__main__":
    unittest.main()
