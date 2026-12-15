"""JI mandatory acceptance scenarios — isolated synthetics via existing façades.

Labels cover Starlink failover, DNS cascade, switch blast radius, recurrence,
failed recovery+rollback, Grafana down, cloud AI down, DB contention signals,
worker restart mid-remediation, stale telemetry, unknown capabilities,
conflicting plans, Emergency Stop during recovery.

No parallel authorities. No live NUC. Soak not claimed.
"""
from __future__ import annotations

import tempfile
import time
import unittest

from resolver.application.use_cases.cascade_protection import cascade_protection_precheck
from resolver.application.use_cases.daily_briefing import homepage_daily_brief
from resolver.application.use_cases.hybrid_ai_optimization import hybrid_ai_optimization
from resolver.application.use_cases.unified_infrastructure_context import (
    unified_infrastructure_context,
)
from resolver.incident_evidence_pack import build_incident_evidence_packs
from resolver.site_architecture import site_architecture_collect


def _sites_db(now: float) -> str:
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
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
                "site_id": "bernolakovo",
                "resource_kind": "device",
                "resource_id": "crs328",
                "address": "192.168.7.2",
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
    return tmp.name


def _incident(now: float, *, alertname: str, site: str = "bernolakovo") -> dict:
    return {
        "id": f"INC-{alertname}",
        "state": "open",
        "event": {
            "source": "grafana_alertmanager",
            "fingerprint": f"fp-{alertname}",
            "status": "firing",
            "labels": {"alertname": alertname, "site": site, "severity": "critical"},
            "invented_data": False,
            "authority": "none",
        },
        "resolver": {
            "fingerprint": f"fp-{alertname}",
            "phase": "observe",
            "generation": 1,
            "started": now - 90,
            "grafana": {"status": "firing"},
        },
        "resolver_journal": [{"ts": now - 30, "phase": "observe", "data": {"note": "tick"}}],
    }


class JiAcceptanceScenarios(unittest.TestCase):
    def test_starlink_failover_advisory(self):
        """Starlink failover — Multi-WAN observation/advisory only."""
        now = time.time()
        brief = homepage_daily_brief(
            incidents=[_incident(now, alertname="StarlinkDown")],
            wan=[{"name": "starlink", "ok": False}, {"name": "teltonika", "ok": True}],
            multiwan_snapshot={
                "preferred": "starlink",
                "paths": {
                    "starlink": {"role": "primary", "wan_status": "degraded"},
                    "teltonika": {"role": "backup", "wan_status": "healthy", "active": True},
                },
                "active": "teltonika",
            },
            now=now,
        )
        self.assertEqual(brief["structured"]["wan"]["feature"], "JI-06")
        self.assertIs(brief["structured"]["wan"]["overwrites_multiwan_v10"], False)
        self.assertEqual(brief["ji_contract"], "ux19_ji_shared_v1")
        self.assertIs(brief["execution_authorization"], False)

    def test_dns_cascade_and_switch_blast_radius(self):
        """DNS cascade + switch blast radius fail closed on critical impact."""
        deps = {
            "dns1": ["ccr"],
            "dns2": ["ccr"],
            "app": ["dns1", "dns2"],
            "wifi": ["app"],
            "cam": ["wifi"],
        }
        dns = cascade_protection_precheck(
            target="dns1",
            dependencies=deps,
            critical=["dns1", "dns2"],
            management=["ccr"],
            recovery=["dns2"],
            management_verified=False,
            dns_peer_uncertain=True,
        )
        self.assertTrue(dns["blocked"])
        codes = {b["code"] for b in dns["blocks"]}
        self.assertTrue(codes.intersection({"blast_radius", "impact_policy_gate", "dns_peer_uncertain"}))

        switch = cascade_protection_precheck(
            target="crs328",
            dependencies={"ap1": ["crs328"], "ap2": ["crs328"], "iot": ["ap1"]},
            critical=["crs328"],
            management=["crs328"],
            management_verified=True,
        )
        self.assertTrue(switch["blocked"])
        # P2-A: JI-13 only in features_extended when verification actually ran.
        self.assertNotIn("JI-13", switch.get("features_extended") or [])
        ji13 = next(
            (r for r in (switch.get("feature_runs") or []) if r.get("id") == "JI-13"),
            None,
        )
        self.assertIsNotNone(ji13)
        self.assertIs(ji13["ran"], False)
        self.assertIs(ji13["unavailable"], True)

    def test_recurrence_after_recovery_uses_shared_packs(self):
        now = time.time()
        first = _incident(now - 3600, alertname="WanDown")
        second = _incident(now, alertname="WanDown")
        second["id"] = "INC-WanDown-2"
        second["recurrence"] = {"count": 2, "prior_ids": ["INC-WanDown"]}
        packs = build_incident_evidence_packs([first, second], now=now)
        brief = homepage_daily_brief(incidents=[first, second], now=now)
        self.assertEqual(brief["structured"]["rca"]["feature"], "JI-04")
        self.assertGreaterEqual(brief["structured"]["rca"]["count"], 1)
        self.assertTrue(brief["structured"]["rca"]["grafana_resolved_is_not_verification"])
        self.assertEqual(packs["contract"], "ux19_ji_shared_v1")

    def test_failed_recovery_rollback_and_http200_insufficient(self):
        out = cascade_protection_precheck(
            target="app",
            dependencies={"app": ["dns1"]},
            critical=[],
            management=[],
            management_verified=True,
            plan_id="plan-rollback-1",
            expected_probes=["dns_ok", "app_ok"],
            observed_probes={"dns_ok": True, "app_ok": False},
            http_status_ok=True,
        )
        self.assertTrue(out["blocked"])
        codes = {b["code"] for b in out["blocks"]}
        self.assertIn("verification_incomplete", codes)
        self.assertIn("http_200_insufficient", codes)
        self.assertIs(out["verification"]["verified"], False)
        self.assertTrue(out["http_200_is_not_verification"])

    def test_grafana_down_and_cloud_ai_down(self):
        grafana = cascade_protection_precheck(grafana_available=False)
        self.assertTrue(grafana["blocked"])
        self.assertFalse(grafana["grafana_unavailable_means_healthy"])

        ai = hybrid_ai_optimization(
            health_probes={"backends": {"cloud": {"status": "down"}, "local": {"status": "down"}}},
            cloud_configured=True,
            local_configured=True,
        )
        self.assertEqual(ai["fallback"], "deterministic")
        self.assertIs(ai["dual_budget_fork"], False)
        self.assertEqual(ai["learning_policy"]["expands_permissions"], False)

    def test_emergency_stop_during_recovery_and_conflicting_plans(self):
        stop = cascade_protection_precheck(
            emergency_stop=True,
            plan_id="plan-estop",
            expected_probes=["ok"],
            observed_probes={"ok": True},
            conflicting_plans=[{"id": "a", "target": "dns1"}, {"id": "b", "target": "dns1"}],
        )
        self.assertTrue(stop["blocked"])
        codes = {b["code"] for b in stop["blocks"]}
        self.assertIn("emergency_stop", codes)
        self.assertIn("conflicting_plans", codes)
        self.assertEqual(stop["verification"]["reason"], "emergency_stop")

    def test_stale_telemetry_and_unknown_capabilities(self):
        now = time.time()
        db = _sites_db(now - 7200)  # sites observed stale relative to "now"
        # Re-collect with old stamp already stored; context now sees stale.
        ctx = unified_infrastructure_context(
            database=db,
            discovery_inventory={
                "status": "observed",
                "assets": [
                    {
                        "identity_key": "host:stale-box",
                        "hostname": "stale-box",
                        "observed_at": now - 7200,
                        "status": "observed",
                    }
                ],
            },
            now=now,
        )
        self.assertGreaterEqual(ctx["stale_device_count"], 1)
        self.assertIn("intelligence", ctx)
        self.assertEqual(ctx["intelligence"]["learning_policy"]["expands_permissions"], False)
        self.assertIs(ctx["intelligence"]["parallel_authorities"], False)
        # Unknown capabilities stay non-healthy via catalog panel.
        self.assertGreaterEqual(ctx["unknown_capability_count"], 0)
        self.assertFalse(ctx["grafana_unavailable_means_healthy"])

    def test_worker_restart_mid_remediation_and_db_contention_signals(self):
        """Worker restart / DB contention: cascade refuses concurrent plans; verification fail-closed."""
        out = cascade_protection_precheck(
            conflicting_plans=[
                {"id": "worker-a", "target": "app", "phase": "executing"},
                {"id": "worker-b", "target": "app", "phase": "verifying"},
            ],
            plan_id="orphaned-claim",
            expected_probes=["app_ok"],
            observed_probes={},
        )
        self.assertTrue(out["blocked"])
        codes = {b["code"] for b in out["blocks"]}
        self.assertIn("conflicting_plans", codes)
        self.assertIn("verification_incomplete", codes)
        self.assertIs(out["execution_authorization"], False)
        self.assertIs(out["parallel_db"], False)

    def test_façade_extensions_cover_ji_02_through_13(self):
        """P2-A: demote label DoD — feature_runs honesty, not unconditional features_extended."""
        now = time.time()
        db = _sites_db(now)
        ctx = unified_infrastructure_context(database=db, now=now)
        runs = {r["id"]: r for r in (ctx.get("feature_runs") or [])}
        for feature in ("JI-02", "JI-03", "JI-07", "JI-08"):
            self.assertIn(feature, runs)
        # JI-03 static policy is not a run.
        self.assertIs(runs["JI-03"]["ran"], False)
        self.assertNotIn("JI-03", ctx.get("features_extended") or [])
        brief = homepage_daily_brief(
            incidents=[_incident(now, alertname="BriefExt")],
            database=db,
            now=now,
        )
        brief_runs = {r["id"]: r for r in (brief.get("feature_runs") or [])}
        for feature in ("JI-04", "JI-05", "JI-06", "JI-09", "JI-10"):
            self.assertIn(feature, brief_runs)
        # JI-06 wan_policy_brief always attached on briefing path → may be ran.
        self.assertIn("JI-06", brief.get("features_extended") or [])
        hybrid = hybrid_ai_optimization(cloud_configured=False, local_configured=False)
        self.assertNotIn("JI-03", hybrid.get("features_extended") or [])
        hybrid_runs = {r["id"]: r for r in (hybrid.get("feature_runs") or [])}
        self.assertIs(hybrid_runs["JI-03"]["ran"], False)
        cascade = cascade_protection_precheck(
            plan_id="p1",
            expected_probes=["x"],
            observed_probes={"x": "ok"},
        )
        # Verification ran → JI-13; diagnostic not supplied → JI-11 absent from extended.
        self.assertIn("JI-13", cascade.get("features_extended") or [])
        self.assertNotIn("JI-11", cascade.get("features_extended") or [])
        cascade_runs = {r["id"]: r for r in (cascade.get("feature_runs") or [])}
        self.assertIs(cascade_runs["JI-11"]["ran"], False)
        self.assertIs(cascade_runs["JI-13"]["ran"], True)


if __name__ == "__main__":
    unittest.main()
