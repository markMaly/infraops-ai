"""JARVIS 3.0 Phase 4 — AI Memory hermetic tests (fail-closed, no physical writes)."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from resolver.application.use_cases.memory_intelligence import (
    MemoryIntelligenceService,
    memory_feature_honesty,
)
from resolver.domain.contracts.memory import (
    BehaviorBaseline,
    EvidenceRecommendation,
    HistoricalCorrelationFact,
    IncidentMemoryRecord,
    LearningFeedback,
    MEMORY_SCHEMA_VERSION,
    RCAKnowledgeEntry,
    RemediationOutcomeMemory,
    twin_dependent_predictive_statuses,
)
from resolver.infrastructure.persistence.memory_store import SqliteMemoryStore


class Phase4AiMemoryContractTests(unittest.TestCase):
    def test_incident_memory_rejects_physical_authority(self):
        with self.assertRaises(ValueError):
            IncidentMemoryRecord(
                id="imem_1",
                incident_id="inc_1",
                fingerprint="fp-a",
                status="open",
                authorizes_physical_execution=True,
            )

    def test_correlation_confidence_requires_evidence(self):
        with self.assertRaises(ValueError):
            HistoricalCorrelationFact(
                id="corr_1",
                left_key="inc_a",
                right_key="inc_b",
                relation="co_occur",
                support_count=2,
                first_seen_at=1.0,
                last_seen_at=2.0,
                evidence_ids=(),
                confidence=0.8,
            )

    def test_rca_requires_evidence_and_confirmed_needs_confidence(self):
        with self.assertRaises(ValueError):
            RCAKnowledgeEntry(
                id="rca_1",
                incident_id="inc_1",
                hypothesis="upstream dns",
                evidence_ids=(),
            )
        with self.assertRaises(ValueError):
            RCAKnowledgeEntry(
                id="rca_2",
                incident_id="inc_1",
                hypothesis="upstream dns",
                evidence_ids=("ev_1",),
                confirmed=True,
                confidence=None,
            )

    def test_remediation_failure_requires_kind(self):
        with self.assertRaises(ValueError):
            RemediationOutcomeMemory(
                id="rem_1",
                fingerprint="fp-a",
                strategy_id="strat_1",
                outcome="failure",
                evidence_ids=("ev_1",),
                failure_kind=None,
            )

    def test_baseline_rejects_invented_data(self):
        with self.assertRaises(ValueError):
            BehaviorBaseline(
                id="base_1",
                asset_id="asset_1",
                metric="cpu_pct",
                window_seconds=600,
                sample_count=3,
                median=10.0,
                invented_data=True,
            )

    def test_recommendation_requires_evidence_no_default_score(self):
        with self.assertRaises(ValueError):
            EvidenceRecommendation(
                id="rec_1",
                fingerprint="fp-a",
                recommendation="restart alloy",
                evidence_ids=(),
            )
        rec = EvidenceRecommendation(
            id="rec_2",
            fingerprint="fp-a",
            recommendation="restart alloy",
            evidence_ids=("ev_1",),
        )
        self.assertIsNone(rec.score)
        self.assertEqual(rec.authority, "none")
        self.assertFalse(rec.authorizes_physical_execution)

    def test_feedback_rejects_non_none_authority(self):
        with self.assertRaises(ValueError):
            LearningFeedback(
                id="fb_1",
                subject_id="rec_2",
                subject_kind="recommendation",
                verdict="approved",
                authority="admission",  # type: ignore[arg-type]
            )

    def test_twin_dependent_surfaces_are_blocked(self):
        statuses = twin_dependent_predictive_statuses(now=100.0)
        self.assertGreaterEqual(len(statuses), 3)
        for row in statuses:
            self.assertEqual(row.readiness, "blocked")
            self.assertEqual(row.authority, "none")
            self.assertIn("Phase 3", row.reason)


class Phase4AiMemoryStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p4-mem-")
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "memory.sqlite"
        self.db.touch()
        os.chmod(self.db, 0o600)
        self.store = SqliteMemoryStore(self.db)
        self.store.ensure_schema()
        self.svc = MemoryIntelligenceService(self.store)

    def test_end_to_end_memory_loop(self):
        incident = self.svc.remember_incident(
            incident_id="inc_dns_1",
            fingerprint="fp-dns-down",
            status="open",
            severity="high",
            summary="dns peer unreachable",
            evidence_ids=("ev_probe_1",),
            now=1_700_000_000.0,
        )
        self.assertEqual(incident.schema_version, MEMORY_SCHEMA_VERSION)
        self.assertEqual(incident.authority, "none")

        corr = self.svc.record_correlation(
            left_key="inc_dns_1",
            right_key="inc_wan_2",
            relation="temporal_cluster",
            support_count=3,
            evidence_ids=("ev_corr_1",),
            confidence=0.7,
            first_seen_at=1_700_000_000.0,
            last_seen_at=1_700_000_100.0,
        )
        self.assertEqual(corr.support_count, 3)

        rca = self.svc.record_rca(
            incident_id="inc_dns_1",
            hypothesis="upstream resolver timeout",
            evidence_ids=("ev_probe_1", "ev_log_1"),
            confidence=0.6,
            source="hermetic",
            now=1_700_000_110.0,
        )
        self.assertFalse(rca.confirmed)

        ok = self.svc.record_remediation_outcome(
            fingerprint="fp-dns-down",
            strategy_id="strat_restart_dns",
            outcome="success",
            evidence_ids=("ev_verify_1",),
            runbook="dns_peer_restart",
            duration_seconds=12.5,
            now=1_700_000_200.0,
        )
        fail = self.svc.record_remediation_outcome(
            fingerprint="fp-dns-down",
            strategy_id="strat_flush_cache",
            outcome="failure",
            evidence_ids=("ev_verify_2",),
            failure_kind="failed_verification",
            now=1_700_000_250.0,
        )
        self.assertEqual(ok.outcome, "success")
        self.assertEqual(fail.outcome, "failure")
        self.assertFalse(ok.authorizes_physical_execution)

        baseline = self.svc.capture_behavior_baseline(
            asset_id="dns_peer_1",
            metric="query_latency_ms",
            samples=[10.0, 12.0, 11.0, 13.0, 40.0],
            window_seconds=600,
            unit="ms",
            now=1_700_000_300.0,
        )
        self.assertEqual(baseline.sample_count, 5)
        self.assertIsNotNone(baseline.p95)

        rec = self.svc.recommend_from_evidence(
            fingerprint="fp-dns-down",
            recommendation="Prefer verified dns_peer_restart over flush_cache",
            evidence_ids=("ev_verify_1", "ev_verify_2"),
            rank=1,
            score=0.75,
            rationale="success memory + failed flush",
            now=1_700_000_350.0,
        )
        fb = self.svc.record_learning_feedback(
            subject_id=rec.id,
            subject_kind="recommendation",
            verdict="approved",
            note="operator agrees advisory ranking",
            now=1_700_000_360.0,
        )
        self.assertEqual(fb.verdict, "approved")

        snap = self.svc.snapshot_for_fingerprint("fp-dns-down", now=1_700_000_400.0)
        self.assertEqual(len(snap.incidents), 1)
        self.assertGreaterEqual(len(snap.correlations), 1)
        self.assertEqual(len(snap.rca), 1)
        self.assertEqual(len(snap.remediations), 2)
        self.assertEqual(len(snap.recommendations), 1)
        self.assertEqual(snap.authority, "none")
        self.assertFalse(snap.authorizes_physical_execution)
        self.assertTrue(all(s.readiness == "blocked" for s in snap.predictive_surfaces))

        # Persistence round-trip
        loaded = self.store.get_incident("inc_dns_1")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.fingerprint, "fp-dns-down")
        self.assertEqual(self.store.get_baseline("dns_peer_1", "query_latency_ms").median, baseline.median)

    def test_fail_closed_on_corrupt_payload(self):
        self.svc.remember_incident(
            incident_id="inc_x",
            fingerprint="fp-x",
            status="open",
            evidence_ids=("ev_1",),
            now=10.0,
        )
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE jarvis_incident_memory SET payload=? WHERE incident_id=?",
                (json.dumps({"authority": "admission", "schema_version": MEMORY_SCHEMA_VERSION}), "inc_x"),
            )
            db.commit()
        self.assertIsNone(self.store.get_incident("inc_x"))

    def test_baseline_capture_rejects_empty_samples(self):
        with self.assertRaises(ValueError):
            self.svc.capture_behavior_baseline(
                asset_id="a1",
                metric="cpu",
                samples=[],
                window_seconds=60,
            )

    def test_honesty_matrix_marks_twin_surfaces_blocked(self):
        honesty = memory_feature_honesty()
        self.assertEqual(honesty["depends_on_phase2_pr28"], "NO")
        self.assertEqual(honesty["topology_cascade_forecast"], "BLOCKED")
        self.assertEqual(honesty["physical_execution"], "DISABLED")
        self.assertEqual(honesty["phase4_overall"], "PARTIAL")


if __name__ == "__main__":
    unittest.main()
