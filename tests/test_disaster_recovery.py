"""Disaster recovery and high availability hermetic tests (no physical failover)."""
from __future__ import annotations

import os
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path

from resolver.application.use_cases.disaster_recovery import (
    DisasterRecoveryService,
    disaster_recovery_feature_honesty,
)
from resolver.domain.contracts.disaster_recovery import (
    DR_SCHEMA_VERSION,
    BackupArtifact,
    DependencyBlockedContract,
    DrRunbookBinding,
    FailoverPlan,
    HaHealthProjection,
    RestoreRehearsalReport,
    SiteAgentPosture,
    dependency_blocked_contract,
    dependency_blocked_dr_statuses,
    new_backup_artifact,
    sha256_hex,
    verify_backup_artifact,
)
from resolver.infrastructure.persistence.disaster_recovery_store import (
    SqliteDisasterRecoveryStore,
)


class Phase7DrContractTests(unittest.TestCase):
    def test_backup_rejects_dr_ready_and_physical_flags(self):
        with self.assertRaises(ValueError):
            BackupArtifact(
                id="bak_1",
                artifact_id="art_1",
                source_label="agent.sqlite",
                content_sha256="a" * 64,
                manifest_sha256="b" * 64,
                size_bytes=1,
                claims_dr_ready=True,
            )
        with self.assertRaises(ValueError):
            BackupArtifact(
                id="bak_2",
                artifact_id="art_2",
                source_label="agent.sqlite",
                content_sha256="a" * 64,
                manifest_sha256="b" * 64,
                size_bytes=1,
                authorizes_physical_execution=True,
            )

    def test_backup_verify_fails_on_tamper(self):
        content = b"sqlite-backup-bytes"
        manifest = b'{"schema":1}'
        artifact = new_backup_artifact(
            artifact_id="art_tamper",
            source_label="agent.sqlite",
            content=content,
            manifest=manifest,
            evidence_ids=("ev_1",),
            now=1_700_000_000.0,
        )
        self.assertEqual(artifact.status, "verified")
        tampered = verify_backup_artifact(
            artifact,
            content=b"tampered-bytes",
            expected_manifest_sha256=artifact.manifest_sha256,
        )
        self.assertEqual(tampered.status, "tampered")
        self.assertEqual(tampered.failure.code, "backup_tampered")

    def test_rehearsal_rejects_prod_restore_and_service_start(self):
        with self.assertRaises(ValueError):
            RestoreRehearsalReport(
                id="reh_1",
                rehearsal_id="rehearsal_1",
                artifact_id="art_1",
                mode="report_only",
                report_sha256="c" * 64,
                staged_privately=False,
                production_paths_touched=True,
                services_started=False,
            )
        with self.assertRaises(ValueError):
            RestoreRehearsalReport(
                id="reh_2",
                rehearsal_id="rehearsal_2",
                artifact_id="art_1",
                mode="report_only",
                report_sha256="c" * 64,
                staged_privately=False,
                production_paths_touched=False,
                services_started=True,
            )
        with self.assertRaises(ValueError):
            RestoreRehearsalReport(
                id="reh_3",
                rehearsal_id="rehearsal_3",
                artifact_id="art_1",
                mode="report_only",
                report_sha256="c" * 64,
                staged_privately=False,
                production_paths_touched=False,
                services_started=False,
                production_authorized=True,
            )

    def test_failover_plan_blocks_physical_and_unavailable_green(self):
        with self.assertRaises(ValueError):
            FailoverPlan(
                id="fo_1",
                plan_id="plan_1",
                primary_site="bernolakovo",
                secondary_site="malachov",
                mode="planning_only",
                secondary_capacity_sufficient=True,
                connectivity="unavailable",
                rpo_advisory_seconds=300,
                rto_advisory_seconds=900,
                ready_for_failover=True,
                failover_enabled=False,
                restoration_planning_only=True,
            )
        with self.assertRaises(ValueError):
            FailoverPlan(
                id="fo_2",
                plan_id="plan_2",
                primary_site="bernolakovo",
                secondary_site="malachov",
                mode="planning_only",
                secondary_capacity_sufficient=True,
                connectivity="available",
                rpo_advisory_seconds=300,
                rto_advisory_seconds=900,
                ready_for_failover=True,
                failover_enabled=True,
                restoration_planning_only=True,
            )

    def test_ha_projection_keeps_cluster_honest(self):
        with self.assertRaises(ValueError):
            HaHealthProjection(
                id="ha_1",
                control_plane_id="nuc_1",
                cluster_control_plane="not_configured",
                node_count_observed=1,
                independent_watchdog_ok=True,
                multi_node_evidence=False,
                ha_complete=True,
            )
        # Single-node watchdog must not flip cluster to configured.
        with self.assertRaises(ValueError):
            HaHealthProjection(
                id="ha_2",
                control_plane_id="nuc_1",
                cluster_control_plane="multi_node_observed",
                node_count_observed=1,
                independent_watchdog_ok=True,
                multi_node_evidence=True,
                ha_complete=False,
            )
        ok = HaHealthProjection(
            id="ha_3",
            control_plane_id="nuc_1",
            cluster_control_plane="not_configured",
            node_count_observed=1,
            independent_watchdog_ok=True,
            multi_node_evidence=False,
            ha_complete=False,
        )
        self.assertEqual(ok.cluster_control_plane, "not_configured")

    def test_runbook_bind_fail_closed_on_mismatch(self):
        with self.assertRaises(ValueError):
            DrRunbookBinding(
                id="rb_1",
                runbook_id="dr_rb_1",
                tip_sha="a" * 40,
                artifact_digest="b" * 64,
                expected_tip_sha="a" * 40,
                expected_artifact_digest="c" * 64,
                status="bound",
            )

    def test_site_agent_write_authority_forbidden(self):
        with self.assertRaises(ValueError):
            SiteAgentPosture(
                id="sap_1",
                agent_id="agent_malachov",
                site_id="malachov",
                write_authority=True,
                hmac_verified=True,
                nonce_accepted=True,
                archive_snapshot_quality="good",
                latest_snapshot_quality="good",
                command_receiver_enabled=False,
            )
        with self.assertRaises(ValueError):
            SiteAgentPosture(
                id="sap_2",
                agent_id="agent_malachov",
                site_id="malachov",
                write_authority=False,
                hmac_verified=True,
                nonce_accepted=True,
                archive_snapshot_quality="good",
                latest_snapshot_quality="good",
                command_receiver_enabled=True,
            )

    def test_dependency_blocked_surfaces_honest(self):
        rows = dependency_blocked_dr_statuses(now=100.0)
        surfaces = {r.surface: r.readiness for r in rows}
        self.assertEqual(surfaces["twin_site_loss_sim_library"], "DEPENDENCY_BLOCKED")
        self.assertEqual(surfaces["physical_failover_execution"], "BLOCKED")
        self.assertEqual(surfaces["live_nuc_dr_readiness_claim"], "BLOCKED")

    def test_dependency_blocked_contract_refuses_execution_flags(self):
        with self.assertRaises(ValueError):
            DependencyBlockedContract(
                id="dbc_1",
                surface="twin_site_loss_sim_library",
                gate="phase3_twin",
                readiness="DEPENDENCY_BLOCKED",
                reason="wait",
                simulation_executed=True,
            )
        with self.assertRaises(ValueError):
            DependencyBlockedContract(
                id="dbc_2",
                surface="twin_site_loss_sim_library",
                gate="phase3_twin",
                readiness="VERIFIED",  # type: ignore[arg-type]
                reason="must stay blocked",
            )
        contract = dependency_blocked_contract(
            surface="rehearsal_outcome_memory_retrieve",
            scenario_id="reh_mem_1",
            now=100.0,
        )
        self.assertEqual(contract.readiness, "DEPENDENCY_BLOCKED")
        self.assertEqual(contract.gate, "phase4_memory")
        self.assertFalse(contract.memory_retrieved)


class Phase7DrServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p7-dr-")
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "dr.sqlite"
        self.db.touch()
        os.chmod(self.db, 0o600)
        self.store = SqliteDisasterRecoveryStore(self.db)
        self.store.ensure_schema()
        self.svc = DisasterRecoveryService(self.store)

    def test_backup_ledger_and_tamper_event(self):
        content = b"phase7-backup-payload"
        manifest = b'{"backup":"v1"}'
        artifact = self.svc.record_hashed_backup(
            artifact_id="art_ok",
            source_label="agent.sqlite",
            content=content,
            manifest=manifest,
            evidence_ids=("ev_bak_1",),
            now=1_700_000_000.0,
        )
        self.assertEqual(artifact.schema_version, DR_SCHEMA_VERSION)
        self.assertEqual(artifact.authority, "none")
        self.assertFalse(artifact.claims_dr_ready)

        ok = self.svc.verify_backup_integrity(
            artifact_id="art_ok",
            content=content,
            expected_manifest_sha256=artifact.manifest_sha256,
            now=1_700_000_010.0,
        )
        self.assertEqual(ok.status, "verified")

        bad = self.svc.verify_backup_integrity(
            artifact_id="art_ok",
            content=b"not-the-backup",
            expected_manifest_sha256=artifact.manifest_sha256,
            now=1_700_000_020.0,
        )
        self.assertEqual(bad.status, "tampered")

        events = self.svc.drain_pending_events()
        types = [e["type"] for e in events]
        self.assertIn("backup.ledger_recorded", types)
        self.assertIn("backup.artifact_verified", types)
        self.assertIn("backup.artifact_tampered", types)
        for event in events:
            self.assertEqual(event["authority"], "none")
            self.assertEqual(event["source"], "phase7.disaster_recovery")

    def test_restore_rehearsal_report_only(self):
        content = b"db"
        manifest = b"{}"
        artifact = self.svc.record_hashed_backup(
            artifact_id="art_reh",
            source_label="agent.sqlite",
            content=content,
            manifest=manifest,
            now=1_700_000_100.0,
        )
        report = self.svc.emit_restore_rehearsal_report(
            artifact_id=artifact.artifact_id,
            report_body={"databases": [], "requires_operator_review": True},
            mode="report_only",
            evidence_ids=("ev_reh_1",),
            now=1_700_000_110.0,
        )
        self.assertFalse(report.staged_privately)
        self.assertEqual(report.mode, "report_only")
        self.assertFalse(report.production_paths_touched)
        self.assertFalse(report.services_started)
        self.assertFalse(report.production_authorized)
        self.assertEqual(report.report_sha256, sha256_hex(
            b'{"automatic_replay":false,"databases":[],"production_authorized":false,'
            b'"requires_operator_review":true}'
        ))

        with self.assertRaisesRegex(ValueError, "stage_private_requires_isolated_rehearsal"):
            self.svc.emit_restore_rehearsal_report(
                artifact_id=artifact.artifact_id,
                report_body={"databases": [], "requires_operator_review": True},
                mode="stage_private",
                now=1_700_000_115.0,
            )

        with self.assertRaises(ValueError):
            self.svc.emit_restore_rehearsal_report(
                artifact_id=artifact.artifact_id,
                report_body={"production_authorized": True},
                now=1_700_000_120.0,
            )
        events = self.svc.drain_pending_events()
        self.assertTrue(
            any(e["type"] == "restore_rehearsal.prod_restore_blocked" for e in events)
        )

    def test_failover_planner_unavailable_not_green(self):
        plan = self.svc.plan_failover(
            plan_id="bernolakovo_malachov",
            primary_site="bernolakovo",
            secondary_site="malachov",
            connectivity="unavailable",
            secondary_capacity_sufficient=True,
            missing_capabilities=(),
            rpo_advisory_seconds=600,
            rto_advisory_seconds=1800,
            now=1_700_000_200.0,
        )
        self.assertFalse(plan.ready_for_failover)
        self.assertFalse(plan.failover_enabled)
        self.assertTrue(plan.physical_failover_blocked)
        self.assertTrue(plan.restoration_planning_only)
        self.assertEqual(plan.connectivity, "unavailable")

        with self.assertRaises(PermissionError):
            self.svc.attempt_physical_failover(plan_id=plan.plan_id, now=1_700_000_201.0)

        events = self.svc.drain_pending_events()
        types = [e["type"] for e in events]
        self.assertIn("site.connectivity_unavailable", types)
        self.assertIn("failover.physical_blocked", types)
        self.assertNotIn(
            True,
            [e.get("payload", {}).get("fabricated_dr_green") for e in events if e["type"] == "site.connectivity_unavailable"],
        )

    def test_ha_projection_single_node_not_configured(self):
        projection = self.svc.project_ha_health(
            control_plane_id="nuc_bernolakovo",
            node_count_observed=1,
            independent_watchdog_ok=True,
            multi_node_evidence=False,
            now=1_700_000_300.0,
        )
        self.assertEqual(projection.cluster_control_plane, "not_configured")
        self.assertFalse(projection.ha_complete)
        self.assertFalse(projection.multi_node_evidence)

        multi = self.svc.project_ha_health(
            control_plane_id="nuc_bernolakovo",
            node_count_observed=2,
            independent_watchdog_ok=True,
            multi_node_evidence=True,
            evidence_ids=("ev_node_a", "ev_node_b"),
            now=1_700_000_310.0,
        )
        self.assertEqual(multi.cluster_control_plane, "multi_node_observed")
        self.assertFalse(multi.ha_complete)

    def test_site_agent_observe_only(self):
        posture = self.svc.record_site_agent_posture(
            agent_id="malachov_agent",
            site_id="malachov",
            hmac_verified=True,
            nonce_accepted=True,
            archive_snapshot_quality="archive_ok",
            latest_snapshot_quality="latest_stale",
            now=1_700_000_400.0,
        )
        self.assertFalse(posture.write_authority)
        self.assertFalse(posture.command_receiver_enabled)
        loaded = self.store.get_posture("malachov_agent")
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded.archive_snapshot_quality, "archive_ok")

    def test_runbook_bind_mismatch_fail_closed(self):
        tip = "b7e39a5d92d5fe273a3b01e0d7accfa922255f23"
        digest = "d" * 64
        bound = self.svc.bind_runbook(
            runbook_id="dr_restore_rehearsal",
            tip_sha=tip,
            artifact_digest=digest,
            expected_tip_sha=tip,
            expected_artifact_digest=digest,
            evidence_ids=("ev_rb_1",),
            now=1_700_000_500.0,
        )
        self.assertEqual(bound.status, "bound")

        with self.assertRaises(ValueError):
            self.svc.bind_runbook(
                runbook_id="dr_restore_rehearsal",
                tip_sha=tip,
                artifact_digest="e" * 64,
                expected_tip_sha=tip,
                expected_artifact_digest=digest,
                now=1_700_000_510.0,
            )
        events = self.svc.drain_pending_events()
        self.assertTrue(any(e["type"] == "runbook.bind_mismatch" for e in events))

    def test_feature_honesty_map(self):
        honesty = disaster_recovery_feature_honesty()
        self.assertEqual(honesty["backup_restore_contracts"], "ACCEPTED")
        self.assertEqual(honesty["failover_planner_planning_only"], "ACCEPTED")
        self.assertEqual(honesty["ha_health_projection"], "ACCEPTED")
        self.assertEqual(honesty["runbook_as_code_bind"], "ACCEPTED")
        self.assertEqual(honesty["site_agent_observe_posture"], "ACCEPTED")
        self.assertEqual(honesty["eda_event_envelopes_backup_restore_site"], "ACCEPTED")
        self.assertEqual(honesty["phase7_hermetic_acceptance"], "ACCEPTED")
        self.assertEqual(honesty["twin_site_loss_sim_library"], "DEPENDENCY_BLOCKED")
        self.assertEqual(honesty["rehearsal_outcome_memory_retrieve"], "DEPENDENCY_BLOCKED")
        self.assertEqual(honesty["post_restore_heal_verify_hooks"], "DEPENDENCY_BLOCKED")
        self.assertEqual(honesty["physical_failover_execution"], "BLOCKED")
        self.assertEqual(honesty["phase7_overall"], "PARTIAL")
        self.assertEqual(honesty["production_acceptance"], "NO-GO")
        self.assertEqual(honesty["transactional_dr_outbox"], "IMPLEMENTED")
        self.assertEqual(honesty["isolated_restore_rehearsal"], "IMPLEMENTED")
        self.assertEqual(honesty["dr_outbox_drain_fencing"], "IMPLEMENTED")
        self.assertEqual(honesty["event_bus_composition"], "WIRED")
        self.assertEqual(honesty["legacy_cross_site_dr"], "PARALLEL_NOT_PHASE7_AUTHORITY")
        self.assertEqual(honesty["legacy_sqlite_backup"], "PARALLEL_NOT_PHASE7_AUTHORITY")

    def test_dependency_blocked_adapters_refuse(self):
        twin = self.svc.refuse_twin_site_loss_sim(
            scenario_id="site_loss_malachov",
            evidence_ids=("ev_sim_req",),
            now=1_700_000_700.0,
        )
        mem = self.svc.refuse_rehearsal_memory_retrieve(
            scenario_id="reh_prior_1",
            now=1_700_000_710.0,
        )
        heal = self.svc.refuse_post_restore_heal_verify(
            scenario_id="post_restore_1",
            now=1_700_000_720.0,
        )
        self.assertEqual(twin.gate, "phase3_twin")
        self.assertEqual(mem.gate, "phase4_memory")
        self.assertEqual(heal.gate, "phase6_self_heal")
        for row in (twin, mem, heal):
            self.assertEqual(row.readiness, "DEPENDENCY_BLOCKED")
            self.assertFalse(row.simulation_executed)
            self.assertFalse(row.memory_retrieved)
            self.assertFalse(row.heal_verify_executed)
            self.assertEqual(row.authority, "none")

    def test_corrupt_authority_payload_fail_closed(self):
        content = b"x"
        manifest = b"y"
        artifact = self.svc.record_hashed_backup(
            artifact_id="art_corrupt",
            source_label="agent.sqlite",
            content=content,
            manifest=manifest,
            now=1_700_000_600.0,
        )
        # Poison the stored row with authority upgrade — store must refuse decode.
        import json
        import sqlite3
        from contextlib import closing

        with closing(sqlite3.connect(self.db)) as db:
            row = db.execute(
                "SELECT payload FROM jarvis_dr_backup_artifacts WHERE artifact_id=?",
                (artifact.artifact_id,),
            ).fetchone()
            payload = json.loads(row[0])
            payload["authority"] = "admission"
            payload["claims_dr_ready"] = True
            db.execute(
                "UPDATE jarvis_dr_backup_artifacts SET payload=? WHERE artifact_id=?",
                (json.dumps(payload), artifact.artifact_id),
            )
            db.commit()
        self.assertIsNone(self.store.get_backup("art_corrupt"))


class Phase7Int005TransactionalOutboxTests(unittest.TestCase):
    """INT-005: durable outbox, crash between mutation and publish, isolated rehearsal."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p7-int005-")
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "dr.sqlite"
        self.db.touch()
        os.chmod(self.db, 0o600)
        self.store = SqliteDisasterRecoveryStore(self.db)
        self.store.ensure_schema()
        self.svc = DisasterRecoveryService(self.store)

    def test_crash_after_state_rolls_back_state_and_outbox(self):
        content = b"crash-backup"
        manifest = b'{"m":1}'
        with self.assertRaisesRegex(RuntimeError, "injected_crash_after_state_before_outbox"):
            self.svc.record_hashed_backup(
                artifact_id="art_crash",
                source_label="agent.sqlite",
                content=content,
                manifest=manifest,
                now=1_700_001_000.0,
                _fail_after_state=True,
            )
        self.assertIsNone(self.store.get_backup("art_crash"))
        self.assertEqual(self.store.outbox_status_counts(), {})
        self.assertEqual(self.svc.drain_pending_events(), ())

    def test_outbox_survives_process_restart(self):
        content = b"durable-backup"
        manifest = b'{"m":2}'
        artifact = self.svc.record_hashed_backup(
            artifact_id="art_restart",
            source_label="agent.sqlite",
            content=content,
            manifest=manifest,
            now=1_700_001_100.0,
        )
        self.assertEqual(artifact.status, "verified")
        # Simulate process crash/restart: new service instance, same durable DB.
        restarted = DisasterRecoveryService(SqliteDisasterRecoveryStore(self.db))
        pending = restarted.drain_pending_events()
        types = [e["type"] for e in pending]
        self.assertIn("backup.ledger_recorded", types)
        self.assertIn("backup.artifact_verified", types)
        self.assertEqual(restarted.outbox_status_counts().get("pending"), 2)
        loaded = restarted._store.get_backup("art_restart")
        self.assertIsNotNone(loaded)

    def test_publish_pending_to_bus_marks_published(self):
        class _FakeBus:
            def __init__(self):
                self.published = []

            def publish(self, event):
                self.published.append(event)
                return {"ok": True, "status": "published", "published": True}

        self.svc.record_hashed_backup(
            artifact_id="art_bus",
            source_label="agent.sqlite",
            content=b"bus-backup",
            manifest=b"{}",
            now=1_700_001_200.0,
        )
        bus = _FakeBus()
        result = self.svc.publish_pending_to_bus(bus)
        self.assertTrue(result["ok"])
        self.assertEqual(result["published"], 2)
        self.assertTrue(result["fenced"])
        self.assertFalse(result["second_bus"])
        self.assertEqual(result["event_bus_composition"], "UNWIRED")
        self.assertEqual(len(bus.published), 2)
        self.assertEqual(self.store.outbox_status_counts().get("published"), 2)
        self.assertNotIn("pending", self.store.outbox_status_counts())
        self.assertNotIn("processing", self.store.outbox_status_counts())

    def test_concurrent_drain_does_not_double_publish(self):
        class _FakeBus:
            def __init__(self):
                self.lock = threading.Lock()
                self.published = []

            def publish(self, event):
                with self.lock:
                    self.published.append(event["event_id"])
                return {"ok": True, "status": "published", "published": True}

        self.svc.record_hashed_backup(
            artifact_id="art_conc",
            source_label="agent.sqlite",
            content=b"conc-backup",
            manifest=b"{}",
            now=1_700_001_210.0,
        )
        pending_before = self.store.outbox_status_counts().get("pending", 0)
        self.assertGreaterEqual(pending_before, 2)
        bus = _FakeBus()
        barrier = threading.Barrier(2)
        results: list[dict] = []
        errors: list[BaseException] = []

        def drain(worker_id: str) -> None:
            store = SqliteDisasterRecoveryStore(self.db, worker_id=worker_id)
            try:
                barrier.wait(timeout=5)
                results.append(dict(store.publish_pending_to_bus(bus)))
            except BaseException as exc:  # noqa: BLE001 — collect thread failures
                errors.append(exc)

        threads = [
            threading.Thread(target=drain, args=("dr-worker-a",)),
            threading.Thread(target=drain, args=("dr-worker-b",)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual(errors, [])
        self.assertEqual(len(bus.published), pending_before)
        self.assertEqual(len(set(bus.published)), pending_before)
        self.assertEqual(self.store.outbox_status_counts().get("published"), pending_before)
        self.assertNotIn("pending", self.store.outbox_status_counts())
        self.assertEqual(sum(int(r.get("published") or 0) for r in results), pending_before)

    def test_mid_batch_publish_marks_prior_rows_published(self):
        class _FlakyBus:
            def __init__(self):
                self.published = []
                self.calls = 0

            def publish(self, event):
                self.calls += 1
                if self.calls == 2:
                    raise RuntimeError("bus_mid_batch")
                self.published.append(event["event_id"])
                return {"ok": True, "status": "published", "published": True}

        self.svc.record_hashed_backup(
            artifact_id="art_mid",
            source_label="agent.sqlite",
            content=b"mid-backup",
            manifest=b"{}",
            now=1_700_001_220.0,
        )
        self.assertEqual(self.store.outbox_status_counts().get("pending"), 2)
        bus = _FlakyBus()
        result = self.store.publish_pending_to_bus(bus)
        self.assertFalse(result["ok"])
        self.assertEqual(result["published"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["retried"], 1)
        counts = self.store.outbox_status_counts()
        self.assertEqual(counts.get("published"), 1)
        self.assertEqual(counts.get("pending"), 1)
        self.assertNotIn("processing", counts)
        self.assertEqual(len(bus.published), 1)

    def test_crash_after_publish_before_mark_stays_processing(self):
        class _FakeBus:
            def __init__(self):
                self.published = []

            def publish(self, event):
                self.published.append(event["event_id"])
                return {"ok": True, "status": "published", "published": True}

        self.svc.record_hashed_backup(
            artifact_id="art_crash_mark",
            source_label="agent.sqlite",
            content=b"crash-mark",
            manifest=b"{}",
            now=1_700_001_230.0,
        )
        bus = _FakeBus()
        with self.assertRaisesRegex(RuntimeError, "injected_crash_after_publish_before_mark"):
            self.store.publish_pending_to_bus(bus, _fail_after_publish_before_mark=True)
        counts = self.store.outbox_status_counts()
        self.assertEqual(counts.get("processing"), 2)
        self.assertNotIn("pending", counts)
        self.assertNotIn("published", counts)
        recovered = self.store.recover_expired_leases(now=time.time() + 120.0)
        self.assertEqual(recovered, 2)
        self.assertEqual(self.store.outbox_status_counts().get("pending"), 2)

    def test_legacy_outbox_schema_migrates_for_fencing(self):
        legacy = Path(self.tmp.name) / "legacy-dr.sqlite"
        with closing(sqlite3.connect(legacy)) as db:
            db.execute(
                """
                CREATE TABLE jarvis_dr_outbox (
                    outbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('pending','published','failed')),
                    schema_version TEXT NOT NULL
                )
                """
            )
            db.execute(
                """
                INSERT INTO jarvis_dr_outbox(
                    event_id, event_type, subject, body, created_at, status, schema_version
                ) VALUES (?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    "evt_legacy_1",
                    "backup.ledger_recorded",
                    "art_legacy",
                    '{"event_id":"evt_legacy_1","type":"backup.ledger_recorded",'
                    '"source":"phase7.disaster_recovery","subject":"art_legacy",'
                    '"authority":"none","schema_version":"infra-event-v2"}',
                    1.0,
                    "jarvis-dr-ha-v1",
                ),
            )
            db.commit()

        class _FakeBus:
            def __init__(self):
                self.published = []

            def publish(self, event):
                self.published.append(event)
                return {"ok": True}

        store = SqliteDisasterRecoveryStore(legacy, worker_id="dr-legacy")
        store.ensure_schema()
        with closing(sqlite3.connect(legacy)) as db:
            cols = {row[1] for row in db.execute("PRAGMA table_info(jarvis_dr_outbox)")}
            sql = db.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='jarvis_dr_outbox'"
            ).fetchone()[0]
        self.assertIn("claimed_by", cols)
        self.assertIn("fencing_token", cols)
        self.assertIn("'processing'", sql)
        self.assertIn("'dlq'", sql)
        self.assertIn("attempts", cols)
        bus = _FakeBus()
        result = store.publish_pending_to_bus(bus)
        self.assertTrue(result["ok"])
        self.assertEqual(result["published"], 1)
        self.assertEqual(store.outbox_status_counts().get("published"), 1)

    def test_lease_renew_prevents_steal_during_slow_publish(self):
        class _SlowBus:
            def __init__(self):
                self.lock = threading.Lock()
                self.published = []

            def publish(self, event):
                time.sleep(0.35)
                with self.lock:
                    self.published.append(event["event_id"])
                return {"ok": True}

        self.svc.record_hashed_backup(
            artifact_id="art_lease",
            source_label="agent.sqlite",
            content=b"lease-backup",
            manifest=b"{}",
            now=1_700_001_240.0,
        )
        pending_before = self.store.outbox_status_counts().get("pending", 0)
        bus = _SlowBus()
        barrier = threading.Barrier(2)
        errors: list[BaseException] = []

        def drain(worker_id: str) -> None:
            store = SqliteDisasterRecoveryStore(
                self.db, worker_id=worker_id, lease_seconds=0.2
            )
            try:
                barrier.wait(timeout=5)
                store.publish_pending_to_bus(bus)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [
            threading.Thread(target=drain, args=("dr-slow-a",)),
            threading.Thread(target=drain, args=("dr-slow-b",)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)
        self.assertEqual(errors, [])
        self.assertEqual(len(bus.published), pending_before)
        self.assertEqual(len(set(bus.published)), pending_before)
        self.assertEqual(self.store.outbox_status_counts().get("published"), pending_before)

    def test_lost_heartbeat_lease_is_reported_and_not_marked_published(self):
        class _LostRenewalStore(SqliteDisasterRecoveryStore):
            def __init__(self, database):
                super().__init__(database, worker_id="dr-lost-renewal", lease_seconds=0.15)
                self.renewal_count = 0

            def renew_lease(self, outbox_id, fencing_token, record_failure=True):
                self.renewal_count += 1
                return {"ok": self.renewal_count == 1}

        class _SlowBus:
            def publish(self, event):
                time.sleep(0.2)
                return {"ok": True}

        store = _LostRenewalStore(self.db)
        service = DisasterRecoveryService(store)
        service.record_hashed_backup(
            artifact_id="art_lost_renewal",
            source_label="agent.sqlite",
            content=b"lost-renewal",
            manifest=b"{}",
            now=1_700_001_249.0,
        )

        result = store.publish_pending_to_bus(_SlowBus())

        self.assertFalse(result["ok"])
        self.assertFalse(result["lease_renewed"])
        self.assertEqual(result["published"], 0)
        self.assertEqual(store.outbox_status_counts().get("pending"), 2)

    def test_failed_publish_retries_then_dead_letters(self):
        class _AlwaysFail:
            def publish(self, event):
                return {"ok": False, "status": "rejected"}

        store = SqliteDisasterRecoveryStore(self.db, max_attempts=2)
        svc = DisasterRecoveryService(store)
        svc.record_hashed_backup(
            artifact_id="art_dlq",
            source_label="agent.sqlite",
            content=b"dlq-backup",
            manifest=b"{}",
            now=1_700_001_250.0,
        )
        bus = _AlwaysFail()
        first = store.publish_pending_to_bus(bus)
        self.assertEqual(first["retried"], 2)
        self.assertEqual(store.outbox_status_counts().get("pending"), 2)
        second = store.publish_pending_to_bus(bus)
        self.assertEqual(second["dlq"], 2)
        self.assertEqual(store.outbox_status_counts().get("dlq"), 2)
        third = store.publish_pending_to_bus(bus)
        self.assertEqual(third["attempted"], 0)

    def test_mark_outbox_published_requires_fencing_token(self):
        class _FakeBus:
            def publish(self, event):
                return {"ok": True}

        self.svc.record_hashed_backup(
            artifact_id="art_fence_mark",
            source_label="agent.sqlite",
            content=b"fence-mark",
            manifest=b"{}",
            now=1_700_001_260.0,
        )
        pending = list(self.svc.drain_pending_events())
        event_ids = [e["event_id"] for e in pending]
        with self.assertRaises(TypeError):
            self.store.mark_outbox_published(event_ids)  # type: ignore[call-arg]
        other = SqliteDisasterRecoveryStore(self.db, worker_id="intruder")
        marked = other.mark_outbox_published(
            event_ids, fencing_tokens={eid: 1 for eid in event_ids}
        )
        self.assertEqual(marked, 0)
        self.assertEqual(self.store.outbox_status_counts().get("pending"), len(event_ids))

    def test_staging_proven_kwarg_cannot_bypass_isolation(self):
        artifact = self.svc.record_hashed_backup(
            artifact_id="art_stage_bypass",
            source_label="agent.sqlite",
            content=b"db",
            manifest=b"{}",
            now=1_700_001_270.0,
        )
        with self.assertRaises(TypeError):
            self.svc.emit_restore_rehearsal_report(  # type: ignore[call-arg]
                artifact_id=artifact.artifact_id,
                report_body={"databases": []},
                mode="stage_private",
                _staging_proven=True,
            )

    def test_drain_publishes_onto_real_sqlite_event_bus(self):
        from resolver.bootstrap.phase2_wiring import (
            drain_disaster_recovery_outbox,
            event_bus_factory,
            event_store_factory,
        )

        self.svc.record_hashed_backup(
            artifact_id="art_eda",
            source_label="agent.sqlite",
            content=b"eda-backup",
            manifest=b"{}",
            now=1_700_001_280.0,
        )
        pending_ids = {e["event_id"] for e in self.svc.drain_pending_events()}
        event_store = event_store_factory(self.db)
        bus = event_bus_factory(
            self.db, event_store=event_store, worker_id="eda-dr"
        )
        # Recreate DR service against the composition-wired bus.
        wired = DisasterRecoveryService(self.store, event_bus=bus)
        result = drain_disaster_recovery_outbox(
            disaster_recovery_store=self.store,
            event_bus=bus,
        )
        self.assertTrue(result["ok"])
        self.assertFalse(result["second_bus"])
        self.assertEqual(result["event_bus_composition"], "WIRED")
        self.assertEqual(self.store.outbox_status_counts().get("published"), len(pending_ids))
        with closing(sqlite3.connect(self.db)) as db:
            rows = db.execute("SELECT event_id FROM bus_outbox").fetchall()
        bus_ids = {row[0] for row in rows}
        self.assertTrue(pending_ids.issubset(bus_ids))
        self.assertIs(wired._event_bus, bus)

    def test_real_bus_crash_after_publish_before_mark_is_idempotent(self):
        from resolver.bootstrap.phase2_wiring import event_bus_factory, event_store_factory

        self.svc.record_hashed_backup(
            artifact_id="art_eda_crash",
            source_label="agent.sqlite",
            content=b"eda-crash",
            manifest=b"{}",
            now=1_700_001_290.0,
        )
        pending_ids = {e["event_id"] for e in self.svc.drain_pending_events()}
        self.assertGreaterEqual(len(pending_ids), 2)
        bus = event_bus_factory(
            self.db, event_store=event_store_factory(self.db), worker_id="eda-crash"
        )
        with self.assertRaisesRegex(RuntimeError, "injected_crash_after_publish_before_mark"):
            self.store.publish_pending_to_bus(bus, _fail_after_publish_before_mark=True)
        with closing(sqlite3.connect(self.db)) as db:
            persisted = {
                row[0]
                for row in db.execute("SELECT event_id FROM infra_events").fetchall()
            }
        self.assertTrue(pending_ids & persisted)
        recovered = self.store.recover_expired_leases(now=time.time() + 120.0)
        self.assertGreaterEqual(recovered, 1)
        result = self.store.publish_pending_to_bus(bus)
        self.assertTrue(result["ok"])
        self.assertEqual(result["published"], len(pending_ids))
        self.assertEqual(self.store.outbox_status_counts().get("published"), len(pending_ids))
        self.assertNotIn("dlq", self.store.outbox_status_counts())
        with closing(sqlite3.connect(self.db)) as db:
            for event_id in pending_ids:
                n = db.execute(
                    "SELECT COUNT(*) FROM infra_events WHERE event_id=?",
                    (event_id,),
                ).fetchone()[0]
                self.assertEqual(n, 1)

    def test_planted_dr_db_event_id_does_not_false_ack_fake_bus(self):
        class _FakeBus:
            def __init__(self):
                self.published = []

            def publish(self, event):
                self.published.append(event["event_id"])
                return {"ok": True, "status": "published", "published": True}

        self.svc.record_hashed_backup(
            artifact_id="art_false_ack",
            source_label="agent.sqlite",
            content=b"false-ack",
            manifest=b"{}",
            now=1_700_001_292.0,
        )
        pending = list(self.svc.drain_pending_events())
        planted_id = pending[0]["event_id"]
        with closing(sqlite3.connect(self.db)) as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS infra_events (
                    event_id TEXT NOT NULL UNIQUE
                )
                """
            )
            db.execute(
                "INSERT INTO infra_events(event_id) VALUES (?)",
                (planted_id,),
            )
            db.commit()
        bus = _FakeBus()
        result = self.store.publish_pending_to_bus(bus)
        self.assertTrue(result["ok"])
        self.assertEqual(len(bus.published), len(pending))
        self.assertIn(planted_id, bus.published)
        self.assertEqual(self.store.outbox_status_counts().get("published"), len(pending))

    def test_path_bearing_double_does_not_false_ack_planted_event_id(self):
        class _PathBus:
            def __init__(self, path):
                self.path = path
                self.published = []

            def publish(self, event):
                self.published.append(event["event_id"])
                return {"ok": True, "status": "published", "published": True}

        self.svc.record_hashed_backup(
            artifact_id="art_path_double",
            source_label="agent.sqlite",
            content=b"path-double",
            manifest=b"{}",
            now=1_700_001_293.0,
        )
        pending = list(self.svc.drain_pending_events())
        planted_id = pending[0]["event_id"]
        with closing(sqlite3.connect(self.db)) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS infra_events (event_id TEXT NOT NULL UNIQUE, body TEXT)"
            )
            db.execute(
                "INSERT INTO infra_events(event_id, body) VALUES (?, ?)",
                (planted_id, '{"event_id":"%s"}' % planted_id),
            )
            db.commit()
        bus = _PathBus(self.db)
        result = self.store.publish_pending_to_bus(bus)
        self.assertTrue(result["ok"])
        self.assertEqual(result["event_bus_composition"], "UNWIRED")
        self.assertEqual(len(bus.published), len(pending))
        self.assertIn(planted_id, bus.published)

    def test_already_on_bus_requires_matching_event_body(self):
        from resolver.bootstrap.phase2_wiring import event_bus_factory, event_store_factory

        self.svc.record_hashed_backup(
            artifact_id="art_body_mismatch",
            source_label="agent.sqlite",
            content=b"body-mismatch",
            manifest=b"{}",
            now=1_700_001_294.0,
        )
        pending = list(self.svc.drain_pending_events())
        target = pending[0]
        bus = event_bus_factory(
            self.db, event_store=event_store_factory(self.db), worker_id="eda-mismatch"
        )
        mutated = dict(target)
        mutated["subject"] = "mutated-subject"
        mutated["payload"] = {"tampered": True}
        bus.publish(mutated)
        store = SqliteDisasterRecoveryStore(self.db, max_attempts=1)
        result = store.publish_pending_to_bus(bus)
        self.assertFalse(result["ok"])
        counts = store.outbox_status_counts()
        self.assertNotEqual(counts.get("published"), len(pending))
        self.assertTrue(counts.get("dlq") or counts.get("pending") or counts.get("failed"))

    def test_legacy_parallel_dr_surfaces_are_not_phase7_authority(self):
        report = self.svc.legacy_parallel_dr_surfaces()
        self.assertFalse(report["phase7_replaces_legacy"])
        self.assertEqual(report["authority"], "none")
        self.assertEqual(
            report["surfaces"]["resolver.cross_site_dr"],
            "PARALLEL_NOT_PHASE7_AUTHORITY",
        )
        self.assertEqual(
            report["surfaces"]["scripts.sqlite_backup"],
            "PARALLEL_NOT_PHASE7_AUTHORITY",
        )
        with self.assertRaises(PermissionError):
            self.svc.refuse_legacy_dr_authority_upgrade(surface="resolver.cross_site_dr")

    def test_dr_events_do_not_stick_bus_outbox_in_retry(self):
        from resolver.bootstrap.phase2_wiring import (
            drain_disaster_recovery_outbox,
            event_bus_factory,
            event_store_factory,
            register_standard_consumers,
        )

        self.svc.record_hashed_backup(
            artifact_id="art_eda_filter",
            source_label="agent.sqlite",
            content=b"eda-filter",
            manifest=b"{}",
            now=1_700_001_295.0,
        )
        pending_ids = {e["event_id"] for e in self.svc.drain_pending_events()}
        bus = event_bus_factory(
            self.db, event_store=event_store_factory(self.db), worker_id="eda-filter"
        )
        register_standard_consumers(bus)
        drain = drain_disaster_recovery_outbox(
            disaster_recovery_store=self.store,
            event_bus=bus,
        )
        self.assertTrue(drain["ok"])
        dispatched = bus.drain_outbox()
        self.assertGreaterEqual(int(dispatched.get("delivered") or 0), len(pending_ids))
        with closing(sqlite3.connect(self.db)) as db:
            rows = db.execute(
                "SELECT event_id, status, last_error FROM bus_outbox"
            ).fetchall()
        by_id = {row[0]: (row[1], row[2]) for row in rows}
        for event_id in pending_ids:
            self.assertIn(event_id, by_id)
            status, last_error = by_id[event_id]
            self.assertNotEqual(status, "retry", msg=f"{event_id} stuck retry: {last_error}")
            self.assertNotIn("filter_miss", str(last_error or ""))

    def test_isolated_restore_rehearsal_stages_and_removes(self):
        content = b"sqlite-fixture-bytes"
        digest = sha256_hex(content)
        self.svc.record_hashed_backup(
            artifact_id="art_reh_iso",
            source_label="agent.sqlite",
            content=content,
            manifest=b'{"schema":1}',
            now=1_700_001_300.0,
        )
        result = self.svc.run_isolated_restore_rehearsal(
            artifact_id="art_reh_iso",
            content=content,
            expected_content_sha256=digest,
            evidence_ids=("ev_iso_1",),
            now=1_700_001_310.0,
        )
        self.assertEqual(result.verified_content_sha256, digest)
        self.assertEqual(result.staged_bytes, len(content))
        self.assertTrue(result.staging_removed)
        self.assertFalse(result.production_paths_touched)
        self.assertFalse(result.services_started)
        self.assertFalse(result.production_authorized)
        self.assertEqual(result.report.mode, "stage_private")
        self.assertTrue(result.report.staged_privately)
        events = self.svc.drain_pending_events()
        self.assertTrue(
            any(e["type"] == "restore_rehearsal.report_emitted" for e in events)
        )

    def test_isolated_rehearsal_requires_durable_backup_identity(self):
        content = b"unregistered-backup-bytes"
        with self.assertRaisesRegex(ValueError, "backup_artifact_missing"):
            self.svc.run_isolated_restore_rehearsal(
                artifact_id="missing_artifact",
                content=content,
                expected_content_sha256=sha256_hex(content),
            )

        registered = b"registered-backup-bytes"
        self.svc.record_hashed_backup(
            artifact_id="art_identity_bound",
            source_label="agent.sqlite",
            content=registered,
            manifest=b"{}",
        )
        with self.assertRaisesRegex(ValueError, "backup_checksum_mismatch"):
            self.svc.run_isolated_restore_rehearsal(
                artifact_id="art_identity_bound",
                content=content,
                expected_content_sha256=sha256_hex(content),
            )
        stored = self.store.get_backup("art_identity_bound")
        self.assertEqual(stored.status, "tampered")

    def test_isolated_rehearsal_rejects_substituted_expected_digest(self):
        content = b"durable-backup-bytes"
        self.svc.record_hashed_backup(
            artifact_id="art_expected_digest",
            source_label="agent.sqlite",
            content=content,
            manifest=b"{}",
        )
        with self.assertRaisesRegex(ValueError, "backup_checksum_mismatch"):
            self.svc.run_isolated_restore_rehearsal(
                artifact_id="art_expected_digest",
                content=content,
                expected_content_sha256=sha256_hex(b"caller-selected-bytes"),
            )
        stored = self.store.get_backup("art_expected_digest")
        self.assertEqual(stored.status, "verified")

    def test_isolated_rehearsal_rejects_tampered_content(self):
        content = b"good"
        digest = sha256_hex(content)
        self.svc.record_hashed_backup(
            artifact_id="art_reh_bad",
            source_label="agent.sqlite",
            content=content,
            manifest=b"{}",
            now=1_700_001_400.0,
        )
        with self.assertRaisesRegex(ValueError, "backup_checksum_mismatch"):
            self.svc.run_isolated_restore_rehearsal(
                artifact_id="art_reh_bad",
                content=b"tampered",
                expected_content_sha256=digest,
                now=1_700_001_410.0,
            )

    def test_physical_failover_still_blocked_with_durable_event(self):
        with self.assertRaises(PermissionError):
            self.svc.attempt_physical_failover(plan_id="plan_blocked", now=1_700_001_500.0)
        events = self.svc.drain_pending_events()
        self.assertTrue(any(e["type"] == "failover.physical_blocked" for e in events))


if __name__ == "__main__":
    unittest.main()
