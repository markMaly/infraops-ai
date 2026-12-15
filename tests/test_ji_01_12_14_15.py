"""JI-01 / JI-12 / JI-14 / JI-15 façade + route contract tests.

Consumes ux19_ji_shared_v1 packs — never forks a second incident DB.
"""
from __future__ import annotations

import importlib.util
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.application.use_cases.cascade_protection import cascade_protection_precheck
from resolver.application.use_cases.daily_briefing import (
    daily_infrastructure_briefing,
    homepage_daily_brief,
)
from resolver.application.use_cases.hybrid_ai_optimization import hybrid_ai_optimization
from resolver.application.use_cases.unified_infrastructure_context import (
    unified_infrastructure_context,
)
from resolver.incident_evidence_pack import build_incident_evidence_packs
from resolver.site_architecture import site_architecture_collect

ROOT = Path(__file__).resolve().parents[1]


def _incident(now: float) -> dict:
    return {
        "id": "INC-JI-1",
        "state": "open",
        "event": {
            "source": "grafana_alertmanager",
            "fingerprint": "fp-ji-1",
            "status": "firing",
            "labels": {"alertname": "StarlinkDown", "site": "bernolakovo"},
            "invented_data": False,
            "authority": "none",
        },
        "resolver": {
            "fingerprint": "fp-ji-1",
            "phase": "observe",
            "generation": 1,
            "started": now - 60,
            "grafana": {"status": "firing"},
        },
    }


class JiFacadesTests(unittest.TestCase):
    def test_ji01_requires_bernolakovo_malachov_and_freshness(self):
        now = time.time()
        with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
            site_architecture_collect(
                tmp.name,
                [
                    {
                        "site_id": "bernolakovo",
                        "display_name": "Bernolákovo",
                        "role": "primary",
                        "cidr_hints": ["192.168.7.0/24"],
                    },
                    {
                        "site_id": "malachov",
                        "display_name": "Malachov",
                        "role": "secondary",
                        "cidr_hints": ["192.168.20.0/24"],
                    },
                ],
                [
                    {
                        "site_id": "bernolakovo",
                        "resource_kind": "device",
                        "resource_id": "ccr2004",
                        "address": "192.168.7.1",
                    },
                    {
                        "site_id": "malachov",
                        "resource_kind": "device",
                        "resource_id": "hex",
                        "address": "192.168.20.1",
                    },
                ],
                now=now,
            )
            packs = build_incident_evidence_packs([_incident(now)], now=now)
            ctx = unified_infrastructure_context(
                database=tmp.name,
                evidence_packs=packs,
                now=now,
            )
        self.assertTrue(ctx["ok"])
        self.assertEqual(ctx["feature"], "JI-01")
        self.assertEqual(ctx["missing_sites"], [])
        self.assertEqual(ctx["ji_contract"], "ux19_ji_shared_v1")
        self.assertIs(ctx["invented_data"], False)
        self.assertIs(ctx["parallel_db"], False)
        self.assertGreaterEqual(ctx["device_count"], 2)
        self.assertEqual(ctx["provenance"]["evidence_packs"], "ux19_ji_shared_v1")
        self.assertFalse(ctx["grafana_unavailable_means_healthy"])

    def test_ji01_missing_sites_unknown_not_invented(self):
        ctx = unified_infrastructure_context(sites={"sites": []}, allow_caller_sites=True)
        self.assertIn("bernolakovo", ctx["missing_sites"])
        self.assertIn("malachov", ctx["missing_sites"])
        self.assertIs(ctx["invented_data"], False)

    def test_ji12_cloud_down_deterministic_fallback_no_budget_fork(self):
        out = hybrid_ai_optimization(
            health_probes={
                "backends": {
                    "cloud": {"status": "down"},
                    "local": {"status": "unknown"},
                }
            },
            cloud_configured=True,
            local_configured=False,
        )
        self.assertTrue(out["ok"])
        self.assertEqual(out["feature"], "JI-12")
        self.assertTrue(out["cloud_down"])
        self.assertEqual(out["fallback"], "deterministic")
        self.assertIn("deterministic", out["optimized_backends"])
        self.assertIs(out["dual_budget_fork"], False)
        self.assertEqual(out["budget_authority"], "hybrid_ai_token_usage")
        self.assertIs(out["recommendations_authorize_mutation"], False)

    def test_ji12_emergency_stop(self):
        out = hybrid_ai_optimization(emergency_stop=True)
        self.assertFalse(out["ok"])
        self.assertEqual(out["reason"], "emergency_stop")
        self.assertEqual(out["fallback"], "deterministic")

    def test_ji14_structured_homepage_brief_shares_contract(self):
        now = time.time()
        brief = homepage_daily_brief(incidents=[_incident(now)], now=now)
        self.assertTrue(brief["ok"])
        self.assertEqual(brief["feature"], "JI-14")
        self.assertEqual(brief["consumer"], "homepage")
        self.assertIn("structured", brief)
        self.assertEqual(brief["ji_contract"], "ux19_ji_shared_v1")
        self.assertIsInstance(brief.get("evidence_packs"), dict)
        self.assertEqual(brief["evidence_packs"]["contract"], "ux19_ji_shared_v1")
        self.assertIs(brief["execution_authorization"], False)
        # Base briefing also structured after JI-14.
        base = daily_infrastructure_briefing(incidents=[_incident(now)], now=now)
        self.assertIn("structured", base)
        self.assertEqual(base["structured"]["evidence"]["contract"], "ux19_ji_shared_v1")

    def test_ji15_get_without_target_is_incomplete_precheck(self):
        """AUD-R6-07 honesty: GET /cascade-protection (no target) must not allow:true."""
        out = cascade_protection_precheck()
        self.assertFalse(out["allowed"])
        self.assertTrue(out["blocked"])
        self.assertEqual(out["recovery_recommendation"], "halt_cascade_sensitive_actions")
        self.assertIs(out["execution_authorization"], False)
        self.assertEqual(out["authority"], "none")
        codes = {b["code"] for b in out["blocks"]}
        self.assertIn("incomplete_precheck", codes)

    def test_ji15_emergency_stop_and_blast_radius(self):
        stop = cascade_protection_precheck(emergency_stop=True)
        self.assertTrue(stop["blocked"])
        self.assertEqual(stop["blocks"][0]["code"], "emergency_stop")
        self.assertIs(stop["execution_authorization"], False)

        deps = {"dns1": ["ccr"], "app": ["dns1"], "wifi": ["app"], "cam": ["wifi"]}
        deep = cascade_protection_precheck(
            target="ccr",
            dependencies=deps,
            critical=["ccr"],
            management=["ccr"],
            management_verified=True,
            http_status_ok=True,
        )
        self.assertTrue(deep["blocked"])
        codes = {b["code"] for b in deep["blocks"]}
        self.assertTrue(codes.intersection({"blast_radius", "impact_policy_gate"}))
        self.assertTrue(deep["http_200_is_not_verification"])

    def test_ji15_conflicting_plans_and_grafana_down(self):
        out = cascade_protection_precheck(
            conflicting_plans=[{"id": "p1", "target": "dns1"}, {"id": "p2", "target": "dns1"}],
            grafana_available=False,
            dns_peer_uncertain=True,
        )
        self.assertTrue(out["blocked"])
        codes = {b["code"] for b in out["blocks"]}
        self.assertIn("conflicting_plans", codes)
        self.assertIn("grafana_unavailable", codes)
        self.assertIn("dns_peer_uncertain", codes)
        self.assertFalse(out["grafana_unavailable_means_healthy"])

    def test_ji15_limited_radius_can_clear_when_verified(self):
        # Advisory resolves unset INFRAOPS_OPERATING_MODE → Monitoring Only (blocks
        # recommendations). Pin Automatic so limited-radius clear is exercisable.
        with patch.dict(os.environ, {"INFRAOPS_OPERATING_MODE": "automatic"}, clear=False):
            out = cascade_protection_precheck(
                target="app",
                dependencies={"app": ["dns1"]},
                critical=[],
                management=[],
                management_verified=True,
                operation_scope="service",
            )
        # Single downstream of dns1→app when targeting app: affected={app}, limited.
        self.assertTrue(out["allowed"])
        self.assertEqual(out["recovery_recommendation"], "proceed_with_independent_verification")

    def test_upgrade_and_mock_expose_ji_routes(self):
        upgrade = (ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
        mock = (ROOT / "scripts" / "ui_mock_server.py").read_text(encoding="utf-8")
        for route in (
            "/unified-infrastructure-context",
            "/daily-briefing",
            "/hybrid-ai-optimization",
            "/cascade-protection",
            "/wan-policy-brief",
            "/incident-evidence-packs",
        ):
            self.assertIn(route, upgrade)
            if route != "/incident-evidence-packs":
                self.assertIn(route, mock)
        self.assertIn("unified_infrastructure_context", upgrade)
        self.assertIn("homepage_daily_brief", upgrade)
        self.assertIn("hybrid_ai_optimization", upgrade)
        self.assertIn("cascade_protection_precheck", upgrade)
        self.assertIn("application/use_cases/unified_infrastructure_context", upgrade)
        self.assertIn("application/use_cases/cascade_protection", upgrade)

    def test_patch_agent_injects_ji_get_routes(self):
        spec = importlib.util.spec_from_file_location(
            "upgrade_v238_ji_routes", ROOT / "upgrades" / "upgrade-infraops-v238.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        from tests.helpers.v238_patch_agent_stub import minimal_agent_for_patch

        patched = mod.patch_agent(minimal_agent_for_patch())
        self.assertIn("if self.path.split('?',1)[0]=='/unified-infrastructure-context':", patched)
        self.assertIn("if self.path.split('?',1)[0]=='/daily-briefing':", patched)
        self.assertIn("if self.path.split('?',1)[0]=='/hybrid-ai-optimization':", patched)
        self.assertIn("if self.path.split('?',1)[0]=='/cascade-protection':", patched)
        self.assertIn("if self.path=='/cascade-protection':", patched)


if __name__ == "__main__":
    unittest.main()
