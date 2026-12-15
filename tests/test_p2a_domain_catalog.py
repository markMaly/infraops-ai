"""P2-A — typed domain catalog contracts (validation + lifecycle)."""
from __future__ import annotations

import unittest

from resolver.domain.contracts.catalog import (
    SCHEMA_VERSION,
    Asset,
    DependencyEdge,
    ExecutionResult,
    KnowledgeRecord,
    OperatorApproval,
    PolicyDecisionRecord,
    PredictionRecord,
    RCAResult,
    RecoveryAction,
    RecoveryPlan,
    TelemetryObservation,
    VerificationEvidenceRecord,
    new_asset,
    new_incident,
)


class DomainCatalogTests(unittest.TestCase):
    def test_asset_and_dependency_validation(self):
        asset = new_asset(kind="router", name="gw-1", site_id="bernolakovo")
        self.assertEqual(asset.schema_version, SCHEMA_VERSION)
        self.assertTrue(asset.id.startswith("asset_"))
        edge = DependencyEdge(
            id="dep_1",
            source_asset_id=asset.id,
            target_asset_id="asset_other",
            relation="uplink",
        )
        self.assertEqual(edge.relation, "uplink")
        with self.assertRaises(ValueError):
            DependencyEdge(
                id="dep_bad",
                source_asset_id=asset.id,
                target_asset_id=asset.id,
                relation="loop",
            )

    def test_telemetry_rejects_nan(self):
        with self.assertRaises(ValueError):
            TelemetryObservation(
                id="t1",
                asset_id="a1",
                metric="cpu",
                value=float("nan"),
            )

    def test_incident_rca_prediction(self):
        inc = new_incident(fingerprint="fp-1", status="firing")
        rca = RCAResult(
            id="rca_1",
            incident_id=inc.id,
            hypothesis="link flap",
            confidence=0.7,
        )
        self.assertEqual(rca.incident_id, inc.id)
        with self.assertRaises(ValueError):
            PredictionRecord(
                id="p1",
                asset_id="a1",
                metric="disk",
                forecast=1.0,
                horizon_seconds=60,
                confidence=0.5,
                invented_data=True,
            )

    def test_recovery_physical_requires_admission(self):
        plan = RecoveryPlan(id="plan_1", incident_id="inc_1", objective="restore dns")
        with self.assertRaises(ValueError):
            RecoveryAction(
                id="act_1",
                plan_id=plan.id,
                kind="write",
                target="peer-a",
                physical_write=True,
                authority="none",
            )
        action = RecoveryAction(
            id="act_2",
            plan_id=plan.id,
            kind="write",
            target="peer-a",
            physical_write=True,
            authority="admission",
        )
        result = ExecutionResult(
            id="ex_1",
            action_id=action.id,
            status="verified",
            verified=True,
            writes=0,
        )
        self.assertTrue(result.verified)

    def test_approval_expiry_and_policy_decision(self):
        approval = OperatorApproval(
            id="ap_1",
            subject_id="plan_1",
            operator_id="op",
            scope="dns_peer",
            approved_at=100.0,
            expires_at=200.0,
        )
        self.assertFalse(approval.expired(now=150.0))
        self.assertTrue(approval.expired(now=201.0))
        decision = PolicyDecisionRecord(
            id="pd_1",
            decision="deny",
            allow=False,
            halt_reason="emergency_stop",
        )
        self.assertFalse(decision.allow)
        with self.assertRaises(ValueError):
            PolicyDecisionRecord(
                id="pd_2",
                decision="bad",
                allow=True,
                halt_reason="emergency_stop",
            )

    def test_verification_and_knowledge(self):
        ev = VerificationEvidenceRecord(
            id="ve_1",
            subject_id="peer-a",
            source="probe",
            ok=True,
            observed_state={"healthy": True},
        )
        self.assertTrue(ev.ok)
        kb = KnowledgeRecord(id="kb_1", topic="dns", body="failover runbook")
        self.assertEqual(kb.version, 1)
        with self.assertRaises(ValueError):
            Asset(id="", kind="x", name="y")


if __name__ == "__main__":
    unittest.main()
