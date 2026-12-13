"""UX-19 ↔ JI-* shared evidence/provenance pack — no second incident DB."""
from __future__ import annotations

import time
import unittest

from resolver.grafana_incident_hooks import intelligence_extension_points
from resolver.incident_evidence_pack import (
    build_incident_evidence_pack,
    build_incident_evidence_packs,
    evidence_pack_for_rca_context,
)
from resolver.application.use_cases.incident_explanations import explain_incident
from resolver.application.use_cases.grafana_incident_center import incident_center_snapshot


def _sample_incident(*, now: float | None = None) -> dict:
    now = time.time() if now is None else float(now)
    return {
        "id": "INC-SHARE-1",
        "state": "open",
        "event": {
            "source": "grafana_alertmanager",
            "fingerprint": "fp-share-1",
            "status": "firing",
            "labels": {"alertname": "WANDown", "site": "bratislava", "severity": "critical"},
            "annotations": {"summary": "WAN link down", "runbook_url": "https://example.invalid/rb"},
            "invented_data": False,
            "authority": "none",
        },
        "resolver": {
            "fingerprint": "fp-share-1",
            "phase": "observe",
            "generation": 1,
            "detail": "watching",
            "started": now - 120,
            "last_received": now - 10,
            "grafana": {"status": "firing"},
        },
        "resolver_journal": [{"ts": now - 60, "phase": "observe", "data": {"note": "tick"}}],
    }


class Ux19JiEvidencePackTests(unittest.TestCase):
    def test_pack_separates_alert_and_remediation(self):
        now = time.time()
        pack = build_incident_evidence_pack(_sample_incident(now=now), now=now)
        self.assertTrue(pack["ok"])
        self.assertEqual(pack["contract"], "ux19_ji_shared_v1")
        self.assertIs(pack["parallel_db"], False)
        self.assertEqual(pack["provenance"]["channel"], "grafana_webhook")
        self.assertNotEqual(pack["alert_state"], pack["remediation_state"])
        self.assertTrue(pack["grafana_resolved_is_not_verification"])
        self.assertIn("briefing", pack["consumers"])
        self.assertIn("rca", pack["consumers"])
        self.assertIn("ji_intelligence_engine", pack["consumers"])

    def test_batch_skips_test_state_and_flags_no_parallel_db(self):
        now = time.time()
        rows = [
            _sample_incident(now=now),
            {"id": "TEST", "state": "test", "event": {}, "resolver": {}},
        ]
        batch = build_incident_evidence_packs(rows, now=now)
        self.assertTrue(batch["ok"])
        self.assertEqual(batch["count"], 1)
        self.assertIs(batch["parallel_db"], False)
        self.assertEqual(batch["contract"], "ux19_ji_shared_v1")

    def test_rca_context_never_treats_grafana_resolve_as_verification(self):
        pack = build_incident_evidence_pack(_sample_incident())
        rca = evidence_pack_for_rca_context(pack)
        self.assertEqual(rca["status"], "observed")
        self.assertTrue(rca["grafana_resolved_is_not_verification"])
        self.assertIs(rca["independently_verified"], False)
        self.assertEqual(rca["contract"], "ux19_ji_shared_v1")

    def test_explain_and_center_attach_shared_contract(self):
        row = _sample_incident()
        explained = explain_incident(row)
        self.assertEqual(explained.get("ji_contract"), "ux19_ji_shared_v1")
        self.assertIsInstance(explained.get("evidence_pack"), dict)
        self.assertTrue(explained["evidence_pack"]["ok"])
        center = incident_center_snapshot([row])
        self.assertEqual(center.get("ji_contract"), "ux19_ji_shared_v1")
        packs = center.get("evidence_packs") or {}
        self.assertTrue(packs.get("ok"))
        self.assertGreaterEqual(packs.get("count") or 0, 1)

    def test_extension_points_advertise_ji_share(self):
        points = intelligence_extension_points()
        self.assertEqual(points["ji_contract"], "ux19_ji_shared_v1")
        self.assertIn("incident_evidence_pack", points["evidence_pack"])
        self.assertEqual(points["evidence_api"], "GET /incident-evidence-packs")
        self.assertIs(points["parallel_db"], False)


if __name__ == "__main__":
    unittest.main()
