"""Exact service-proposal prerequisite classification (no opaque stall)."""
from __future__ import annotations

import unittest

from resolver.service_recovery import (
    DNS_UNREACHABLE_ERRORS,
    classify_service_proposal_blockers,
    format_service_proposal_block_detail,
    service_recovery_observe,
    service_recovery_restart_indicated,
)


class ServiceProposalBlockersTests(unittest.TestCase):
    def test_observation_not_stopped_is_capability_detect(self):
        blockers = classify_service_proposal_blockers(
            grafana="firing",
            emergency_stop=False,
            observation={"status": "unknown", "unit": "app.service", "process_status": "unknown", "dns_health": "unknown"},
            restart_indicated=False,
        )
        self.assertEqual(blockers[0]["code"], "observation_not_stopped")
        self.assertEqual(blockers[0]["category"], "capability_detect")
        detail = format_service_proposal_block_detail(blockers)
        self.assertIn("observation_not_stopped", detail)
        self.assertNotIn("prerequisites unavailable", detail)

    def test_emergency_stop_is_permanent_policy(self):
        blockers = classify_service_proposal_blockers(
            grafana="firing",
            emergency_stop=True,
            observation={"status": "stopped"},
            restart_indicated=False,
        )
        self.assertEqual(blockers[0]["code"], "emergency_stop")
        self.assertEqual(blockers[0]["class"], "permanent")

    def test_stopped_or_restart_indicated_clear(self):
        self.assertEqual(
            classify_service_proposal_blockers(
                grafana="firing",
                emergency_stop=False,
                observation={"status": "stopped"},
                restart_indicated=False,
            ),
            [],
        )
        self.assertEqual(
            classify_service_proposal_blockers(
                grafana="firing",
                emergency_stop=False,
                observation={"status": "process_active", "dns_health": "unreachable"},
                restart_indicated=True,
            ),
            [],
        )

    def test_process_active_unreachable_restart_indicated(self):
        obs = service_recovery_observe(
            {
                "device": "app1",
                "kind": "technitium",
                "unit": "app.service",
                "dns_server": "dns1",
                "probe_domain": "test.example",
                "expected_address": "192.168.7.36",
            },
            lambda _q: {
                "device": "app1",
                "exit_code": 0,
                "unit": "app.service",
                "service": {"LoadState": "loaded", "ActiveState": "active", "SubState": "running"},
            },
            lambda _a: {"server": "dns1", "error": "TimeoutError"},
        )
        self.assertEqual(obs["status"], "process_active")
        self.assertEqual(obs["dns_health"], "unreachable")
        self.assertEqual(obs.get("dns_error_class"), "timeout")
        self.assertTrue(service_recovery_restart_indicated(obs, {"kind": "technitium"}))

    def test_oserror_dns_counts_as_unreachable_when_inactive(self):
        self.assertIn("OSError", DNS_UNREACHABLE_ERRORS)
        obs = service_recovery_observe(
            {
                "device": "app1",
                "kind": "technitium",
                "unit": "app.service",
                "dns_server": "dns1",
                "probe_domain": "test.example",
                "expected_address": "192.168.7.36",
            },
            lambda _q: {
                "device": "app1",
                "exit_code": 0,
                "unit": "app.service",
                "service": {"LoadState": "loaded", "ActiveState": "failed", "SubState": "failed"},
            },
            lambda _a: {"server": "dns1", "error": "OSError"},
        )
        self.assertEqual(obs["status"], "stopped")
        self.assertEqual(obs.get("dns_health"), "unreachable")


class AdmissionVisibilityTests(unittest.TestCase):
    def test_admission_blocked_surfaces_rejection(self):
        from resolver.grafana_incident_visibility import enrich_incident_center_item

        item = {
            "id": "x",
            "state": "queued",
            "event": {"labels": {"alertname": "InfraOps Technitium stopped"}},
            "resolver": {
                "phase": "resolving",
                "grafana": "firing",
                "detail": (
                    "Service recovery blocked (temporary; capability_detect): "
                    "observation_not_stopped: observation.status='unknown'; need stopped"
                ),
            },
        }
        enriched = enrich_incident_center_item(item)
        self.assertEqual(enriched["remediation_state"], "admission_blocked")
        self.assertTrue(enriched["admission_rejection"]["blocked"])
        self.assertIn("observation_not_stopped", enriched["admission_rejection"]["detail"])
        self.assertEqual(enriched["jarvis_activity"]["mode"], "admission_blocked")


if __name__ == "__main__":
    unittest.main()
