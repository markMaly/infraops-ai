"""Memory intelligence hermetic tests (fail-closed, no physical writes)."""
from __future__ import annotations

from contextlib import closing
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


class Phase4P2CompatExportTests(unittest.TestCase):
    def test_contracts_init_unions_phase2_and_memory(self):
        import resolver.domain.contracts as contracts

        # Phase 2 catalog / events must not be dropped by memory exports.
        for name in (
            "SCHEMA_VERSION",
            "IncidentRecord",
            "RCAResult",
            "PredictionRecord",
            "KnowledgeRecord",
            "InfrastructureEvent",
            "EVENT_SCHEMA_VERSION",
            "CapabilityStamp",
            "RecoveryPlan",
        ):
            self.assertTrue(hasattr(contracts, name), msg=f"missing P2 export: {name}")
            self.assertIn(name, contracts.__all__)

        for name in (
            "MEMORY_SCHEMA_VERSION",
            "IncidentMemoryRecord",
            "HistoricalCorrelationFact",
            "RCAKnowledgeEntry",
            "RemediationOutcomeMemory",
            "BehaviorBaseline",
            "EvidenceRecommendation",
            "LearningFeedback",
            "incident_memory_to_catalog",
            "HistoricalCorrelationEvidence",
            "RecurrenceEvidence",
            "CapacityHistoryEvidence",
            "TwinMemoryEvidenceBundle",
        ):
            self.assertTrue(hasattr(contracts, name), msg=f"missing memory export: {name}")
            self.assertIn(name, contracts.__all__)

    def test_ports_init_exports_memory_and_optional_twin(self):
        import resolver.application.ports as ports

        for name in (
            "MemoryStorePort",
            "IncidentMemoryPort",
            "EmergencyStopPort",
            "MemoryEvidencePort",
            "CapacityForecastPort",
        ):
            self.assertTrue(hasattr(ports, name))
            self.assertIn(name, ports.__all__)
        # Twin ports only when Phase 3 module is present (#31).
        twin_present = False
        try:
            import resolver.application.ports.twin as _twin  # noqa: F401

            twin_present = True
        except ImportError:
            twin_present = False
        if twin_present:
            self.assertIn("TwinTopologyPort", ports.__all__)
        else:
            self.assertNotIn("TwinTopologyPort", ports.__all__)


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

    def test_twin_dependent_surfaces_are_evidence_gated(self):
        from resolver.domain.contracts.memory import TWIN_DEPENDENT_PREDICTIVE_SURFACES

        self.assertIn(
            "historical_incident_correlation", TWIN_DEPENDENT_PREDICTIVE_SURFACES
        )
        statuses = twin_dependent_predictive_statuses(now=100.0)
        self.assertGreaterEqual(len(statuses), 5)
        for row in statuses:
            self.assertEqual(row.readiness, "unavailable")
            self.assertEqual(row.authority, "none")
            self.assertIn("INT-001", row.reason)
            self.assertNotIn("DEPENDENCY_BLOCKED", row.reason)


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
        self.assertTrue(
            all(s.readiness == "unavailable" for s in snap.predictive_surfaces)
        )
        self.assertTrue(
            any(s.surface == "historical_incident_correlation" for s in snap.predictive_surfaces)
        )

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
        with closing(sqlite3.connect(self.db)) as db, db:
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
        self.assertIn("SATISFIED", honesty["depends_on_phase2_pr28"])
        self.assertIn("unavailable", honesty["topology_cascade_forecast"])
        self.assertIn("draft #31", honesty["depends_on_phase3_twin_pr31"])
        self.assertEqual(honesty["physical_execution"], "DISABLED")
        self.assertEqual(honesty["phase4_overall"], "PARTIAL")
        self.assertIn("ACCEPTED", honesty["baseline_anomaly_observation"])
        self.assertIn("hermetic", honesty["phase2_catalog_bridge"])
        self.assertIn("ACCEPTED", honesty["fingerprint_recurrence_observation"])
        self.assertIn("ACCEPTED", honesty["ai_confidence_uncertainty"])
        self.assertIn("ACCEPTED", honesty["capacity_forecast_from_samples"])
        self.assertIn("unavailable", honesty["live_twin_recurrence_prediction"])
        self.assertIn("IMPLEMENTED", honesty["memory_evidence_port_int001"])
        self.assertIn("unavailable", honesty["historical_incident_correlation"])
        self.assertEqual(honesty["phase2_final_pass"], "GRANTED")
        self.assertIn("KEEP DRAFT", honesty["draft_pr"])

    def test_twin_predictive_adapters_refuse_fabricated_forecasts(self):
        from resolver.application.use_cases.twin_predictive_adapters import (
            TwinDependencyBlocked,
            TwinPredictiveAdapter,
            assert_no_fabricated_twin_forecast,
            wire_twin_predictive_adapter,
        )
        from resolver.domain.contracts.twin_predictive import TWIN_PREDICTIVE_SURFACES

        adapter = TwinPredictiveAdapter()
        refusal = adapter.topology_cascade_forecast(now=42.0)
        self.assertEqual(refusal.status, "unavailable")
        self.assertIsNone(refusal.forecast)
        self.assertIsNone(refusal.confidence)
        self.assertFalse(refusal.authorizes_physical_execution)
        assert_no_fabricated_twin_forecast(refusal)

        with self.assertRaises(TwinDependencyBlocked):
            adapter.live_twin_recurrence_prediction(raise_on_block=True)

        # Without Twin+Memory deps, every surface is evidence-gated unavailable.
        for surface in TWIN_PREDICTIVE_SURFACES:
            row = adapter.invoke(surface, now=43.0)
            self.assertEqual(row.status, "unavailable")
            self.assertIsNone(row.forecast)
            self.assertIsNone(row.confidence)
            assert_no_fabricated_twin_forecast(row)

        # Memory DI wiring: SqliteMemoryStore + MemoryIntelligenceService.
        wired = wire_twin_predictive_adapter(store=self.store)
        self.assertIs(wired.memory, self.store)
        self.assertIsNotNone(wired.intelligence)
        # Memory alone still cannot satisfy twin-gated surfaces.
        cap = wired.capacity_impact_via_twin_graph(
            "disk_a", "disk_used_percent", now=44.0
        )
        self.assertEqual(cap.status, "unavailable")
        self.assertIn("twin", cap.reason)
        hist = wired.historical_incident_correlation("inc_x", now=45.0)
        self.assertEqual(hist.status, "unavailable")
        self.assertIn("twin", hist.reason)

        statuses = wired.readiness(now=46.0)
        readiness = {row["surface"]: row["readiness"] for row in statuses}
        self.assertEqual(readiness["topology_cascade_forecast"], "blocked")
        self.assertEqual(readiness["historical_incident_correlation"], "blocked")

    def test_recurrence_confidence_capacity_and_history_recommendations(self):
        # Single incident → insufficient recurrence (no invented probability).
        self.svc.remember_incident(
            incident_id="inc_r1",
            fingerprint="fp-recur",
            status="open",
            evidence_ids=("ev_r1",),
            now=1_000.0,
        )
        short = self.svc.fingerprint_recurrence("fp-recur", now=1_100.0)
        self.assertEqual(short.status, "insufficient")
        self.assertFalse(short.invented_probability)

        self.svc.remember_incident(
            incident_id="inc_r2",
            fingerprint="fp-recur",
            status="open",
            evidence_ids=("ev_r2",),
            now=1_000.0 + 3600.0,
        )
        self.svc.remember_incident(
            incident_id="inc_r3",
            fingerprint="fp-recur",
            status="open",
            evidence_ids=("ev_r3",),
            now=1_000.0 + 7200.0,
        )
        recur = self.svc.fingerprint_recurrence("fp-recur", now=10_000.0)
        self.assertEqual(recur.status, "observed")
        self.assertEqual(recur.occurrence_count, 3)
        self.assertIsNotNone(recur.median_interval_seconds)

        # Confidence unavailable without RCA score; available with evidence-backed score.
        missing = self.svc.confidence_uncertainty_for_rca("inc_r1", now=10_100.0)
        self.assertEqual(missing.status, "unavailable")
        self.svc.record_rca(
            incident_id="inc_r1",
            hypothesis="repeat fingerprint",
            evidence_ids=("ev_r1", "ev_r2"),
            confidence=0.8,
            now=10_200.0,
        )
        present = self.svc.confidence_uncertainty_for_rca("inc_r1", now=10_300.0)
        self.assertEqual(present.status, "available")
        self.assertEqual(present.confidence, 0.8)
        self.assertAlmostEqual(present.uncertainty or -1, 0.2, places=5)

        # Capacity forecast from samples (no live Prometheus / no twin graph).
        now = 1_700_000_000.0
        samples = [[now - 3600 * (10 - i), 40.0 + i] for i in range(10)]
        forecast = self.svc.forecast_capacity_from_samples(
            asset_id="disk_a",
            metric="disk_used_percent",
            samples=samples,
            threshold=90.0,
            evidence_ids=("ev_cap_1",),
            now=now,
        )
        self.assertEqual(forecast.authority, "none")
        self.assertFalse(forecast.invented_data)
        self.assertGreaterEqual(forecast.sample_count, 1)
        loaded = self.store.get_capacity_forecast("disk_a", "disk_used_percent")
        self.assertIsNotNone(loaded)

        # History recommendations require enough decided outcomes.
        self.svc.record_remediation_outcome(
            fingerprint="fp-recur",
            strategy_id="strat_good",
            outcome="success",
            evidence_ids=("ev_s1",),
            now=10_400.0,
        )
        self.svc.record_remediation_outcome(
            fingerprint="fp-recur",
            strategy_id="strat_good",
            outcome="success",
            evidence_ids=("ev_s2",),
            now=10_500.0,
        )
        self.svc.record_remediation_outcome(
            fingerprint="fp-recur",
            strategy_id="strat_bad",
            outcome="failure",
            evidence_ids=("ev_f1",),
            failure_kind="failed_verification",
            now=10_600.0,
        )
        self.svc.record_remediation_outcome(
            fingerprint="fp-recur",
            strategy_id="strat_bad",
            outcome="failure",
            evidence_ids=("ev_f2",),
            failure_kind="failed_verification",
            now=10_700.0,
        )
        recs = self.svc.recommend_from_remediation_history("fp-recur", now=10_800.0)
        self.assertGreaterEqual(len(recs), 1)
        self.assertEqual(recs[0].rank, 1)
        self.assertIsNotNone(recs[0].score)
        self.assertGreaterEqual(recs[0].score or 0, 0.5)

    def test_anomaly_and_knowledge_retrieval(self):
        self.svc.capture_behavior_baseline(
            asset_id="dns_peer_1",
            metric="query_latency_ms",
            samples=[10.0, 11.0, 12.0, 10.5, 11.5],
            window_seconds=600,
            now=50.0,
        )
        anom = self.svc.observe_baseline_anomaly(
            asset_id="dns_peer_1",
            metric="query_latency_ms",
            observed_value=30.0,
            evidence_ids=("ev_metric_1",),
            relative_threshold=0.5,
        )
        self.assertTrue(anom.anomalous)
        self.assertEqual(anom.authority, "none")
        with self.assertRaises(ValueError):
            self.svc.observe_baseline_anomaly(
                asset_id="dns_peer_1",
                metric="query_latency_ms",
                observed_value=30.0,
                evidence_ids=(),
            )

        self.svc.remember_incident(
            incident_id="inc_k",
            fingerprint="fp-k",
            status="open",
            evidence_ids=("ev_1",),
            now=60.0,
        )
        self.svc.record_remediation_outcome(
            fingerprint="fp-k",
            strategy_id="strat_k",
            outcome="success",
            evidence_ids=("ev_2",),
            now=70.0,
        )
        self.svc.record_rca(
            incident_id="inc_k",
            hypothesis="peer flap",
            evidence_ids=("ev_1",),
            confidence=0.55,
            now=80.0,
        )
        hits = self.svc.retrieve_knowledge("fp-k")
        kinds = {h.kind for h in hits}
        self.assertIn("remediation", kinds)
        self.assertIn("rca", kinds)

    def test_phase2_catalog_and_eda_compat(self):
        from resolver.domain.contracts.catalog import SCHEMA_VERSION
        from resolver.infrastructure.persistence.event_store import SqliteEventStore

        self.svc.remember_incident(
            incident_id="inc_compat",
            fingerprint="fp-compat",
            status="open",
            severity="high",
            evidence_ids=("ev_c1",),
            correlation_ids=("corr_c1",),
            now=100.0,
        )
        self.svc.record_rca(
            incident_id="inc_compat",
            hypothesis="dns timeout",
            evidence_ids=("ev_c1", "ev_c2"),
            confidence=0.7,
            now=110.0,
        )
        self.svc.record_remediation_outcome(
            fingerprint="fp-compat",
            strategy_id="strat_compat",
            outcome="success",
            evidence_ids=("ev_c3",),
            runbook="dns_peer_restart",
            now=120.0,
        )

        catalog_inc = self.svc.project_incident_to_catalog("inc_compat")
        self.assertEqual(catalog_inc.schema_version, SCHEMA_VERSION)
        self.assertEqual(catalog_inc.fingerprint, "fp-compat")
        catalog_rca = self.svc.project_rca_to_catalog("inc_compat")
        self.assertEqual(catalog_rca.confidence, 0.7)
        knowledge = self.svc.project_remediation_knowledge("fp-compat")
        self.assertEqual(len(knowledge), 1)
        self.assertTrue(knowledge[0].topic.startswith("remediation:"))

        events = self.svc.eda_events_for_fingerprint("fp-compat")
        self.assertGreaterEqual(len(events), 2)
        self.assertTrue(all(e["authority"] == "none" for e in events))

        eda_db = Path(self.tmp.name) / "eda.sqlite"
        store = SqliteEventStore(eda_db)
        ids = self.svc.dual_write_eda_events("fp-compat", store)
        self.assertEqual(len(ids), len(events))
        loaded = store.get(ids[0])
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["authority"], "none")
        self.assertTrue(str(loaded["type"]).startswith("memory."))

    def test_int001_memory_evidence_port_honest_retrieval(self):
        """INT-001: Twin DI contracts — real evidence only; no fabrication."""
        from resolver.application.use_cases.memory_evidence import MemoryEvidenceService
        from resolver.application.use_cases.twin_predictive_adapters import (
            assert_no_fabricated_twin_forecast,
        )
        from resolver.domain.contracts.twin_memory_evidence import (
            TwinMemoryEvidenceBundle,
        )

        evidence = MemoryEvidenceService(self.store)

        # Empty store → unavailable (not invented).
        missing = evidence.historical_correlation("fp-missing", now=50.0)
        self.assertEqual(missing.status, "unavailable")
        self.assertEqual(missing.correlations, ())
        self.assertFalse(missing.invented_data)

        short = evidence.recurrence_evidence("fp-int001", now=50.0)
        self.assertEqual(short.status, "insufficient")
        self.assertEqual(short.reason, "fewer_than_two_incident_memory_rows")

        # Seed observed incidents + correlation + capacity.
        self.svc.remember_incident(
            incident_id="inc_int_1",
            fingerprint="fp-int001",
            status="open",
            evidence_ids=("ev_i1",),
            now=100.0,
        )
        self.svc.remember_incident(
            incident_id="inc_int_2",
            fingerprint="fp-int001",
            status="open",
            evidence_ids=("ev_i2",),
            now=100.0 + 3600.0,
        )
        self.svc.record_correlation(
            left_key="inc_int_1",
            right_key="inc_wan_peer",
            relation="temporal_cluster",
            support_count=2,
            evidence_ids=("ev_corr_i",),
            confidence=0.6,
            first_seen_at=100.0,
            last_seen_at=200.0,
        )
        now = 1_700_000_000.0
        samples = [[now - 3600 * (8 - i), 30.0 + i * 2] for i in range(8)]
        self.svc.forecast_capacity_from_samples(
            asset_id="nuc_disk",
            metric="used_pct",
            samples=samples,
            threshold=90.0,
            evidence_ids=("ev_cap_i",),
            now=now,
        )
        self.svc.capture_behavior_baseline(
            asset_id="nuc_disk",
            metric="used_pct",
            samples=[30.0, 32.0, 34.0, 31.0],
            window_seconds=600,
            now=now,
        )

        short = evidence.recurrence_evidence("fp-int001", now=10_000.0)
        # After one remember only was unavailable; with two → available or insufficient
        # depending on observation — two incidents yields observed.
        self.assertEqual(short.status, "available")
        self.assertIsNotNone(short.observation)
        self.assertEqual(short.observation.status, "observed")
        self.assertFalse(short.invented_probability)

        corr = evidence.historical_correlation("inc_int_1", now=10_100.0)
        self.assertEqual(corr.status, "available")
        self.assertGreaterEqual(len(corr.correlations), 1)

        cap = evidence.capacity_history("nuc_disk", "used_pct", now=10_200.0)
        self.assertEqual(cap.status, "available")
        self.assertIsNotNone(cap.forecast)
        self.assertIsNotNone(cap.baseline)
        self.assertFalse(cap.invented_data)

        bundle = evidence.evidence_bundle(
            "fp-int001",
            capacity_keys=[("nuc_disk", "used_pct")],
            now=10_300.0,
        )
        self.assertIsInstance(bundle, TwinMemoryEvidenceBundle)
        self.assertEqual(bundle.authority, "none")
        self.assertFalse(bundle.authorizes_physical_execution)
        self.assertEqual(bundle.twin_topology_status, "DEPENDENCY_BLOCKED")
        self.assertEqual(bundle.recurrence.status, "available")
        # Correlation via incident ids when fingerprint key empty.
        self.assertEqual(bundle.correlation.status, "available")
        self.assertEqual(bundle.capacity[0].status, "available")

        # #31 TwinPredictiveAdapter DI: Memory store + intelligence, no Twin → unavailable.
        from resolver.application.use_cases.twin_predictive_adapters import (
            wire_twin_predictive_adapter,
        )

        adapter = wire_twin_predictive_adapter(store=self.store)
        recur = adapter.live_twin_recurrence_prediction("fp-int001", now=10_400.0)
        self.assertEqual(recur.status, "unavailable")
        self.assertIn("twin", recur.reason)
        self.assertIsNone(recur.forecast)
        self.assertIsNone(recur.confidence)
        assert_no_fabricated_twin_forecast(recur)

        impact = adapter.capacity_impact_via_twin_graph(
            "nuc_disk", "used_pct", now=10_500.0
        )
        self.assertEqual(impact.status, "unavailable")
        self.assertIn("twin", impact.reason)

        hist = adapter.historical_incident_correlation("inc_int_1", now=10_600.0)
        self.assertEqual(hist.status, "unavailable")
        self.assertIn("twin", hist.reason)

        self.assertEqual(
            adapter.topology_cascade_forecast(now=10_700.0).status, "unavailable"
        )
        self.assertEqual(
            adapter.cross_site_blast_radius_forecast(now=10_800.0).status,
            "unavailable",
        )

    def test_incomplete_twin_returns_unavailable_not_attribute_error(self):
        from resolver.application.use_cases.twin_predictive_adapters import (
            TwinPredictiveAdapter,
            assert_no_fabricated_twin_forecast,
            wire_twin_predictive_adapter,
        )

        class _IncompleteTwin:
            """Missing registry/graph APIs — must not leak AttributeError."""

        adapter = wire_twin_predictive_adapter(twin=_IncompleteTwin(), store=self.store)
        for surface in (
            "topology_cascade_forecast",
            "live_twin_recurrence_prediction",
            "capacity_impact_via_twin_graph",
            "cross_site_blast_radius_forecast",
            "historical_incident_correlation",
        ):
            row = adapter.invoke(
                surface,
                now=50.0,
                target="mikrotik_ccr2004",
                fingerprint="fp-int001",
                asset_id="nuc_disk",
                metric="used_pct",
                key="inc_int_1",
            )
            self.assertEqual(row.status, "unavailable")
            self.assertIsNone(row.forecast)
            assert_no_fabricated_twin_forecast(row)

        # Direct helper path used to leak AttributeError on incomplete registry.
        self.assertEqual(adapter._resolve_asset_id("anything"), "anything")

    def test_memory_sqlite_busy_timeout_is_set(self):
        conn = self.store._connect()
        try:
            timeout_ms = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        finally:
            conn.close()
        self.assertGreaterEqual(int(timeout_ms), 30000)


class Phase4ArchitectureDynamicImportTests(unittest.TestCase):
    def test_concatenated_missing_twin_dynamic_import_fails_gate(self):
        import ast
        from resolver.architecture.dependency_graph import const_str, dynamic_import_target

        tree = ast.parse('importlib.import_module("resolver.domain.twin." + "missing_blast_fixture")')
        call = tree.body[0].value
        self.assertEqual(
            dynamic_import_target(call), "resolver.domain.twin.missing_blast_fixture"
        )
        self.assertEqual(const_str(call.args[0]), "resolver.domain.twin.missing_blast_fixture")

        import scripts.architecture_boundaries as boundaries
        from resolver.architecture import dependency_graph as dg

        # Reconstructing a missing Twin module must be treated as missing_module.
        self.assertNotIn(
            "resolver.domain.twin.missing_blast_fixture",
            dg.discover_modules(Path(__file__).resolve().parents[1]),
        )
        # The actual blast_radius module is present in the combined tree.
        self.assertEqual(boundaries.main(), 0)

    def _gate_with_probe(self, source: str) -> tuple[int, str]:
        import subprocess
        import sys

        root = Path(__file__).resolve().parents[1]
        probe = root / "resolver" / "_arch_probe_dyn.py"
        probe.write_text(source, encoding="utf-8")
        try:
            proc = subprocess.run(
                [sys.executable, str(root / "scripts" / "architecture_boundaries.py")],
                cwd=str(root),
                capture_output=True,
                text=True,
            )
            return proc.returncode, proc.stdout + proc.stderr
        finally:
            if probe.exists():
                probe.unlink()

    def test_variable_fstring_getattr_missing_resolver_loads_fail_gate(self):
        probes = (
            'mod = "resolver.domain.twin.missing_blast_fixture"\n'
            "import importlib\n"
            "importlib.import_module(mod)\n",
            "import importlib\n"
            'importlib.import_module(f"resolver.domain.twin.missing_blast_fixture")\n',
            "import importlib\n"
            'getattr(importlib, "import_module")("resolver.domain.contracts.missing_twin_fixture")\n',
        )
        for source in probes:
            code, out = self._gate_with_probe(source)
            self.assertNotEqual(code, 0, out)
            self.assertIn("ARCHITECTURE_BOUNDARY_FAIL", out)
            self.assertTrue(
                "dynamic_missing_module" in out or "missing_module" in out, out
            )
        # Probe cleanup restores a green gate.
        import scripts.architecture_boundaries as boundaries

        self.assertEqual(boundaries.main(), 0)


class Phase4MemoryTwinCompatTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p4-compat-")
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "memory.sqlite"
        self.db.touch()
        os.chmod(self.db, 0o600)
        self.store = SqliteMemoryStore(self.db)
        self.store.ensure_schema()
        self.svc = MemoryIntelligenceService(self.store)

    def test_store_exposes_twin_predictive_memory_reads(self):
        for name in ("list_by_fingerprint", "list_correlations", "get_capacity_forecast"):
            self.assertTrue(callable(getattr(self.store, name)))
        self.assertTrue(callable(getattr(self.svc, "fingerprint_recurrence")))

    def test_empty_database_is_honest_unavailable(self):
        from resolver.application.use_cases.memory_evidence import MemoryEvidenceService
        from resolver.application.use_cases.twin_predictive_adapters import (
            TwinPredictiveAdapter,
            assert_no_fabricated_twin_forecast,
            wire_twin_predictive_adapter,
        )

        evidence = MemoryEvidenceService(self.store)
        self.assertEqual(evidence.historical_correlation("missing", now=1.0).status, "unavailable")
        self.assertEqual(evidence.recurrence_evidence("fp-empty", now=1.0).status, "insufficient")
        self.assertEqual(
            evidence.capacity_history("asset", "cpu", now=1.0).status, "unavailable"
        )
        adapter = wire_twin_predictive_adapter(store=self.store)
        for surface in (
            "live_twin_recurrence_prediction",
            "capacity_impact_via_twin_graph",
            "historical_incident_correlation",
        ):
            row = adapter.invoke(
                surface,
                now=2.0,
                fingerprint="fp-empty",
                asset_id="asset",
                metric="cpu",
                key="missing",
            )
            self.assertEqual(row.status, "unavailable")
            self.assertIsNone(row.forecast)
            self.assertIsNone(row.confidence)
            assert_no_fabricated_twin_forecast(row)

        missing = TwinPredictiveAdapter()
        row = missing.live_twin_recurrence_prediction("fp-empty", now=3.0)
        self.assertEqual(row.status, "unavailable")
        self.assertIsNone(row.forecast)
        assert_no_fabricated_twin_forecast(row)

    def test_duplicate_ingest_and_replay_preserve_identity(self):
        first = self.svc.remember_incident(
            incident_id="inc_replay",
            fingerprint="fp-replay",
            status="open",
            evidence_ids=("ev_1",),
            now=100.0,
        )
        replay = self.svc.remember_incident(
            incident_id="inc_replay",
            fingerprint="fp-replay",
            status="open",
            evidence_ids=("ev_1",),
            now=200.0,
        )
        self.assertEqual(replay.id, first.id)
        self.assertEqual(replay.opened_at, first.opened_at)
        rows = self.store.list_by_fingerprint("fp-replay")
        self.assertEqual(len(rows), 1)
        observed = self.svc.fingerprint_recurrence("fp-replay", now=300.0)
        self.assertEqual(observed.status, "insufficient")
        self.assertEqual(observed.occurrence_count, 1)
        self.assertEqual(observed.evidence_ids, (first.id,))

        with self.assertRaises(ValueError):
            self.svc.remember_incident(
                incident_id="inc_replay",
                fingerprint="fp-other",
                status="open",
                now=400.0,
            )

    def test_store_upsert_rejects_fingerprint_mutation(self):
        from dataclasses import replace

        first = self.svc.remember_incident(
            incident_id="inc_store_fp",
            fingerprint="fp-store",
            status="open",
            evidence_ids=("ev_s",),
            now=50.0,
        )
        mutated = replace(
            first,
            id="imem_forged",
            fingerprint="fp-mutated",
            updated_at=60.0,
        )
        with self.assertRaises(ValueError) as ctx:
            self.store.upsert_incident(mutated)
        self.assertIn("incident_fingerprint_immutable", str(ctx.exception))
        loaded = self.store.get_incident("inc_store_fp")
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded.id, first.id)
        self.assertEqual(loaded.fingerprint, "fp-store")
        self.assertEqual(self.store.list_by_fingerprint("fp-mutated"), [])

    def test_persistence_survives_restart(self):
        saved = self.svc.remember_incident(
            incident_id="inc_restart",
            fingerprint="fp-restart",
            status="open",
            evidence_ids=("ev_r",),
            now=10.0,
        )
        self.svc.record_correlation(
            left_key="inc_restart",
            right_key="peer",
            relation="co_occur",
            support_count=2,
            evidence_ids=("ev_c",),
            confidence=0.4,
            first_seen_at=10.0,
            last_seen_at=11.0,
        )
        reopened = SqliteMemoryStore(self.db)
        loaded = reopened.get_incident("inc_restart")
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded.id, saved.id)
        self.assertEqual(loaded.opened_at, saved.opened_at)
        facts = reopened.list_correlations("inc_restart")
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0].confidence, 0.4)
        intel = MemoryIntelligenceService(reopened)
        again = intel.remember_incident(
            incident_id="inc_restart",
            fingerprint="fp-restart",
            status="closed",
            now=20.0,
        )
        self.assertEqual(again.id, saved.id)
        self.assertEqual(again.status, "closed")


if __name__ == "__main__":
    unittest.main()
