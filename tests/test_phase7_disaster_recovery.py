"""JARVIS 3.0 Phase 7 — DR/HA hermetic tests (fail-closed, no physical failover)."""
from __future__ import annotations

import os
import tempfile
import unittest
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
            mode="stage_private",
            evidence_ids=("ev_reh_1",),
            now=1_700_000_110.0,
        )
        self.assertTrue(report.staged_privately)
        self.assertFalse(report.production_paths_touched)
        self.assertFalse(report.services_started)
        self.assertFalse(report.production_authorized)
        self.assertEqual(report.report_sha256, sha256_hex(
            b'{"automatic_replay":false,"databases":[],"production_authorized":false,'
            b'"requires_operator_review":true}'
        ))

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
        self.assertFalse(result["second_bus"])
        self.assertEqual(len(bus.published), 2)
        self.assertEqual(self.store.outbox_status_counts().get("published"), 2)
        self.assertNotIn("pending", self.store.outbox_status_counts())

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
