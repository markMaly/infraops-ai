"""JARVIS 3.0 P2-C — InfrastructureEvent projection (read-only)."""
from __future__ import annotations

import unittest

from resolver.application.use_cases.infrastructure_events import project_infrastructure_events
from resolver.domain.contracts.events import (
    clamp_event_authority,
    infrastructure_event,
    project_discovery_observation,
    project_grafana_pack,
    project_recovery_outcome,
)


class InfrastructureEventContractTests(unittest.TestCase):
    def test_redacts_secrets(self):
        event = infrastructure_event(
            type="test",
            source="unit",
            subject="dev1",
            payload={"token": "super-secret", "ok": True, "Authorization": "Bearer abc"},
        )
        self.assertTrue(event.get("redacted"))
        self.assertEqual(event["payload"]["token"], "[redacted]")
        self.assertEqual(event["payload"]["Authorization"], "[redacted]")
        self.assertIs(event["payload"]["ok"], True)
        self.assertEqual(event["authority"], "none")

    def test_authority_never_upgrades_to_execute(self):
        event = infrastructure_event(
            type="x",
            source="y",
            subject="z",
            authority="admission",
        )
        self.assertEqual(event["authority"], "admission")
        clamped = clamp_event_authority({"authority": "execute", "type": "x"})
        self.assertEqual(clamped["authority"], "none")

    def test_grafana_pack_projection(self):
        event = project_grafana_pack(
            {
                "incident_id": "INC-1",
                "alertname": "WanDown",
                "fingerprint": "fp1",
                "grafana_resolved_is_not_verification": True,
                "contract": "ux19_ji_shared_v1",
            },
            now=1.0,
        )
        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event["type"], "incident.evidence_pack")
        self.assertEqual(event["subject"], "INC-1")
        self.assertEqual(event["authority"], "none")
        self.assertIs(event["payload"]["grafana_resolved_is_not_verification"], True)
        # Secrets on the source pack are not projected; redaction covers payload keys.
        secret_event = infrastructure_event(
            type="incident.evidence_pack",
            source="incident_evidence_pack",
            subject="INC-1",
            payload={"api_key": "should-redact"},
        )
        self.assertTrue(secret_event.get("redacted"))

    def test_recovery_and_discovery_projection(self):
        recovery = project_recovery_outcome(
            {"plan_id": "p1", "verified": False, "reason": "probe_missing"},
            now=2.0,
        )
        self.assertEqual(recovery["type"], "recovery.outcome")
        self.assertEqual(recovery["authority"], "none")
        self.assertEqual(recovery["evidence_class"], "unavailable")

        discovery = project_discovery_observation(
            {"identity": "ccr", "status": "observed", "enrolled": True, "site": "bernolakovo"},
            now=3.0,
        )
        self.assertEqual(discovery["type"], "discovery.observation")
        self.assertEqual(discovery["evidence_class"], "enrolled")
        self.assertIs(discovery["payload"]["invented_data"], False)

    def test_compose_use_case(self):
        out = project_infrastructure_events(
            evidence_packs={
                "packs": [{"incident_id": "A", "grafana_resolved_is_not_verification": True}]
            },
            recovery_outcomes=[{"plan_id": "p", "verified": True}],
            discovery_observations=[{"hostname": "ap1", "status": "up"}],
            now=9.0,
        )
        self.assertEqual(out["count"], 3)
        self.assertIs(out["bus"], False)
        self.assertIs(out["parallel_db"], False)
        self.assertIs(out["execution_authorization"], False)
        for event in out["events"]:
            self.assertIn(event["authority"], ("none", "admission"))


if __name__ == "__main__":
    unittest.main()
