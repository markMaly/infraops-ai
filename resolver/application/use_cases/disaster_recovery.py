"""Phase 7 Disaster Recovery & HA use cases — advisory orchestration.

INT-005: DR state mutations and event publication share a transactional outbox
(no volatile in-memory queues). Events may later drain onto the sole EDA bus.
Physical failover, production restore, and site-agent writes stay blocked.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from resolver.application.ports.disaster_recovery import DisasterRecoveryStorePort
from resolver.domain.contracts.disaster_recovery import (
    DR_EVENT_TYPES,
    DR_SCHEMA_VERSION,
    LEGACY_PARALLEL_DR_SURFACES,
    BackupArtifact,
    DependencyBlockedContract,
    DrRunbookBinding,
    DrSliceStatus,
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
from resolver.domain.contracts.event_bus import EventBusPort
from resolver.domain.contracts.events import InfrastructureEvent, infrastructure_event


def _id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


@dataclass(frozen=True)
class DisasterRecoverySnapshot:
    """Aggregated advisory snapshot — authority always none."""

    backups: tuple[BackupArtifact, ...]
    rehearsals: tuple[RestoreRehearsalReport, ...]
    failover_plans: tuple[FailoverPlan, ...]
    ha_projection: HaHealthProjection | None
    runbook_bindings: tuple[DrRunbookBinding, ...]
    site_postures: tuple[SiteAgentPosture, ...]
    blocked_surfaces: tuple[DrSliceStatus, ...]
    pending_events: tuple[InfrastructureEvent, ...]
    authority: str = "none"
    authorizes_physical_execution: bool = False
    physical_failover_blocked: bool = True
    schema_version: str = DR_SCHEMA_VERSION
    transactional_outbox: bool = True


@dataclass(frozen=True)
class IsolatedRehearsalResult:
    """Outcome of an isolated backup verify + private restore rehearsal."""

    report: RestoreRehearsalReport
    verified_content_sha256: str
    staged_bytes: int
    staging_removed: bool
    production_paths_touched: bool
    services_started: bool
    production_authorized: bool


class DisasterRecoveryService:
    """Application service for Phase 7 DR/HA with durable transactional outbox."""

    def __init__(
        self,
        store: DisasterRecoveryStorePort,
        *,
        event_bus: EventBusPort | None = None,
        fail_after_state: bool = False,
    ):
        self._store = store
        self._event_bus = event_bus
        # Test hook: simulate process crash after state SQL, before outbox insert.
        self._fail_after_state = bool(fail_after_state)

    def drain_pending_events(self) -> tuple[InfrastructureEvent, ...]:
        """Return durable pending outbox events (survives process restart)."""
        return tuple(self._store.list_pending_outbox(limit=500))

    def outbox_status_counts(self) -> Mapping[str, int]:
        return self._store.outbox_status_counts()

    def publish_pending_to_bus(
        self, bus: EventBusPort | None = None, *, max_batch: int = 100
    ) -> Mapping[str, Any]:
        """Drain local outbox onto the sole ADR-005 EDA bus — never a second bus."""
        target = bus if bus is not None else self._event_bus
        if target is None:
            raise ValueError("event_bus_port_required")
        return self._store.publish_pending_to_bus(target, max_batch=max_batch)

    def _event(
        self,
        *,
        type: str,
        subject: str,
        payload: Mapping[str, Any] | None = None,
        evidence_class: str = "hermetic",
        now: float | None = None,
    ) -> InfrastructureEvent:
        if type not in DR_EVENT_TYPES:
            raise ValueError("dr_event_type_invalid")
        return infrastructure_event(
            type=type,
            source="phase7.disaster_recovery",
            subject=subject,
            observed_at=now,
            evidence_class=evidence_class,  # type: ignore[arg-type]
            authority="none",
            payload=dict(payload or {}),
            provenance={
                "schema": DR_SCHEMA_VERSION,
                "physical_failover_blocked": True,
                "transactional_outbox": True,
            },
        )

    # --- backup integrity (P7-A1) -----------------------------------------

    def record_hashed_backup(
        self,
        *,
        artifact_id: str,
        source_label: str,
        content: bytes,
        manifest: bytes,
        evidence_ids: Sequence[str] | None = None,
        now: float | None = None,
        _fail_after_state: bool | None = None,
    ) -> BackupArtifact:
        artifact = new_backup_artifact(
            artifact_id=artifact_id,
            source_label=source_label,
            content=content,
            manifest=manifest,
            evidence_ids=evidence_ids,
            now=now,
        )
        events = (
            self._event(
                type="backup.ledger_recorded",
                subject=artifact.artifact_id,
                payload={
                    "content_sha256": artifact.content_sha256,
                    "manifest_sha256": artifact.manifest_sha256,
                    "status": artifact.status,
                    "claims_dr_ready": False,
                },
                now=now,
            ),
            self._event(
                type="backup.artifact_verified",
                subject=artifact.artifact_id,
                payload={"content_sha256": artifact.content_sha256},
                now=now,
            ),
        )
        crash = self._fail_after_state if _fail_after_state is None else bool(_fail_after_state)
        return self._store.record_backup_with_outbox(
            artifact, events, _fail_after_state=crash
        )

    def verify_backup_integrity(
        self,
        *,
        artifact_id: str,
        content: bytes,
        expected_manifest_sha256: str,
        now: float | None = None,
        _fail_after_state: bool | None = None,
    ) -> BackupArtifact:
        existing = self._store.get_backup(artifact_id)
        if existing is None:
            raise ValueError("backup_artifact_missing")
        checked = verify_backup_artifact(
            existing,
            content=content,
            expected_manifest_sha256=expected_manifest_sha256,
        )
        event_type = (
            "backup.artifact_tampered"
            if checked.status == "tampered"
            else "backup.artifact_verified"
        )
        events = (
            self._event(
                type=event_type,
                subject=artifact_id,
                payload={
                    "status": checked.status,
                    "content_sha256": checked.content_sha256,
                    "manifest_sha256": checked.manifest_sha256,
                },
                now=now,
            ),
        )
        crash = self._fail_after_state if _fail_after_state is None else bool(_fail_after_state)
        return self._store.record_backup_with_outbox(
            checked, events, _fail_after_state=crash
        )

    # --- restore rehearsal (P7-A2) + isolated staging ---------------------

    def emit_restore_rehearsal_report(
        self,
        *,
        artifact_id: str,
        report_body: Mapping[str, Any],
        mode: str = "report_only",
        evidence_ids: Sequence[str] | None = None,
        now: float | None = None,
        _fail_after_state: bool | None = None,
    ) -> RestoreRehearsalReport:
        if mode not in ("report_only", "stage_private"):
            raise ValueError("rehearsal_mode_invalid")
        # Honesty: public emit cannot claim stage_private. Only isolated rehearsal
        # may persist that mode after real staging I/O.
        if mode == "stage_private":
            raise ValueError("stage_private_requires_isolated_rehearsal")
        return self._record_rehearsal_report(
            artifact_id=artifact_id,
            report_body=report_body,
            mode="report_only",
            staged_privately=False,
            evidence_ids=evidence_ids,
            now=now,
            _fail_after_state=_fail_after_state,
        )

    def _record_rehearsal_report(
        self,
        *,
        artifact_id: str,
        report_body: Mapping[str, Any],
        mode: str,
        staged_privately: bool,
        evidence_ids: Sequence[str] | None = None,
        now: float | None = None,
        _fail_after_state: bool | None = None,
    ) -> RestoreRehearsalReport:
        if mode == "stage_private" and not staged_privately:
            raise ValueError("stage_private_requires_isolated_rehearsal")
        if report_body.get("production_authorized") is True:
            blocked = self._event(
                type="restore_rehearsal.prod_restore_blocked",
                subject=artifact_id,
                payload={"reason": "production_authorized_flag"},
                now=now,
            )
            self._store.enqueue_outbox_only((blocked,))
            raise ValueError("rehearsal_production_authorization_forbidden")
        if report_body.get("services_started") is True:
            blocked = self._event(
                type="restore_rehearsal.prod_restore_blocked",
                subject=artifact_id,
                payload={"reason": "services_started"},
                now=now,
            )
            self._store.enqueue_outbox_only((blocked,))
            raise ValueError("rehearsal_must_not_start_services")
        body = dict(report_body)
        body.setdefault("automatic_replay", False)
        body.setdefault("requires_operator_review", True)
        body.setdefault("production_authorized", False)
        raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        report = RestoreRehearsalReport(
            id=_id("reh"),
            rehearsal_id=_id("rehearsal"),
            artifact_id=artifact_id,
            mode=mode,  # type: ignore[arg-type]
            report_sha256=sha256_hex(raw),
            staged_privately=bool(mode == "stage_private" and staged_privately),
            production_paths_touched=False,
            services_started=False,
            observed_at=time.time() if now is None else float(now),
            evidence_ids=tuple(evidence_ids or ()),
        )
        events = (
            self._event(
                type="restore_rehearsal.report_emitted",
                subject=report.rehearsal_id,
                payload={
                    "artifact_id": artifact_id,
                    "report_sha256": report.report_sha256,
                    "production_authorized": False,
                    "services_started": False,
                },
                now=now,
            ),
        )
        crash = self._fail_after_state if _fail_after_state is None else bool(_fail_after_state)
        return self._store.record_rehearsal_with_outbox(
            report, events, _fail_after_state=crash
        )

    def run_isolated_restore_rehearsal(
        self,
        *,
        artifact_id: str,
        content: bytes,
        expected_content_sha256: str,
        evidence_ids: Sequence[str] | None = None,
        now: float | None = None,
        _fail_after_state: bool | None = None,
    ) -> IsolatedRehearsalResult:
        """Verify a backup in a private temp tree, stage a recovery copy, report only.

        Never restores production paths or starts services. Staging artifacts are
        removed before return; only the durable report + outbox events remain.
        """
        if not isinstance(content, (bytes, bytearray)) or not content:
            raise ValueError("content_required")
        expected = str(expected_content_sha256 or "").strip().lower()
        existing = self._store.get_backup(artifact_id)
        if existing is None:
            raise ValueError("backup_artifact_missing")
        if existing.status != "verified":
            raise ValueError("backup_artifact_not_verified")
        checked = self.verify_backup_integrity(
            artifact_id=artifact_id,
            content=bytes(content),
            expected_manifest_sha256=existing.manifest_sha256,
            now=now,
            _fail_after_state=_fail_after_state,
        )
        if checked.status != "verified" or expected != checked.content_sha256:
            raise ValueError("backup_checksum_mismatch")

        staging_root = Path(
            tempfile.mkdtemp(prefix="infraops-dr-rehearsal-", dir=None)
        )
        try:
            os.chmod(staging_root, 0o700)
            backup_path = staging_root / "backup.bin"
            staged_path = staging_root / "staged-recovery.bin"
            backup_path.write_bytes(bytes(content))
            os.chmod(backup_path, 0o600)
            if sha256_hex(backup_path.read_bytes()) != expected:
                raise ValueError("backup_checksum_mismatch")
            # Actual private stage: byte-identical recovery candidate, then delete.
            shutil.copyfile(backup_path, staged_path)
            os.chmod(staged_path, 0o600)
            staged_bytes = staged_path.stat().st_size
            if sha256_hex(staged_path.read_bytes()) != expected:
                raise ValueError("staged_recovery_checksum_mismatch")
            staged_path.unlink()
            backup_path.unlink()
            report_body = {
                "schema": 1,
                "artifact_id": artifact_id,
                "verified_content_sha256": expected,
                "staged_bytes": staged_bytes,
                "staging_removed": True,
                "automatic_replay": False,
                "requires_operator_review": True,
                "production_authorized": False,
                "services_started": False,
                "production_paths_touched": False,
            }
            report = self._record_rehearsal_report(
                artifact_id=artifact_id,
                report_body=report_body,
                mode="stage_private",
                staged_privately=True,
                evidence_ids=evidence_ids,
                now=now,
                _fail_after_state=_fail_after_state,
            )
            return IsolatedRehearsalResult(
                report=report,
                verified_content_sha256=expected,
                staged_bytes=staged_bytes,
                staging_removed=True,
                production_paths_touched=False,
                services_started=False,
                production_authorized=False,
            )
        finally:
            shutil.rmtree(staging_root, ignore_errors=True)

    # --- failover planner (P7-A3) + physical block -------------------------

    def plan_failover(
        self,
        *,
        plan_id: str,
        primary_site: str,
        secondary_site: str,
        connectivity: str,
        secondary_capacity_sufficient: bool = False,
        missing_capabilities: Sequence[str] | None = None,
        rpo_advisory_seconds: int | None = None,
        rto_advisory_seconds: int | None = None,
        evidence_ids: Sequence[str] | None = None,
        now: float | None = None,
        _fail_after_state: bool | None = None,
    ) -> FailoverPlan:
        events: list[InfrastructureEvent] = []
        if connectivity == "unavailable":
            ready = False
            events.append(
                self._event(
                    type="site.connectivity_unavailable",
                    subject=secondary_site,
                    payload={"plan_id": plan_id, "fabricated_dr_green": False},
                    evidence_class="unavailable",
                    now=now,
                )
            )
        else:
            ready = bool(
                secondary_capacity_sufficient
                and connectivity in ("available", "degraded")
                and not missing_capabilities
            )
            events.append(
                self._event(
                    type="site.connectivity_observed",
                    subject=secondary_site,
                    payload={"plan_id": plan_id, "connectivity": connectivity},
                    now=now,
                )
            )

        plan = FailoverPlan(
            id=_id("fo"),
            plan_id=plan_id,
            primary_site=primary_site,
            secondary_site=secondary_site,
            mode="planning_only",
            secondary_capacity_sufficient=bool(secondary_capacity_sufficient),
            connectivity=connectivity,  # type: ignore[arg-type]
            rpo_advisory_seconds=rpo_advisory_seconds,
            rto_advisory_seconds=rto_advisory_seconds,
            ready_for_failover=ready,
            failover_enabled=False,
            restoration_planning_only=True,
            observed_at=time.time() if now is None else float(now),
            missing_capabilities=tuple(missing_capabilities or ()),
            evidence_ids=tuple(evidence_ids or ()),
            physical_failover_blocked=True,
        )
        events.extend(
            [
                self._event(
                    type="failover.plan_emitted",
                    subject=plan_id,
                    payload={
                        "ready_for_failover": plan.ready_for_failover,
                        "failover_enabled": False,
                        "physical_failover_blocked": True,
                        "restoration_planning_only": True,
                    },
                    now=now,
                ),
                self._event(
                    type="failover.physical_blocked",
                    subject=plan_id,
                    payload={"reason": "phase7_draft_blocks_physical_failover"},
                    now=now,
                ),
            ]
        )
        crash = self._fail_after_state if _fail_after_state is None else bool(_fail_after_state)
        return self._store.record_plan_with_outbox(
            plan, events, _fail_after_state=crash
        )

    def legacy_parallel_dr_surfaces(self) -> Mapping[str, Any]:
        """Legacy DR/backup modules stay parallel. Phase 7 is not their authority."""
        return {
            "authority": "none",
            "phase7_replaces_legacy": False,
            "live_nuc_dr_readiness_claim": "BLOCKED",
            "surfaces": {
                name: "PARALLEL_NOT_PHASE7_AUTHORITY"
                for name in LEGACY_PARALLEL_DR_SURFACES
            },
        }

    def refuse_legacy_dr_authority_upgrade(self, *, surface: str) -> None:
        """Fail closed if a caller treats a legacy DR surface as Phase 7 authority."""
        name = str(surface or "").strip()
        if name not in LEGACY_PARALLEL_DR_SURFACES:
            raise ValueError("legacy_dr_surface_unknown")
        raise PermissionError("legacy_dr_surface_not_phase7_authority")

    def attempt_physical_failover(self, *, plan_id: str, now: float | None = None) -> None:
        """Hard block — physical failover is never executable from this service."""
        blocked = self._event(
            type="failover.physical_blocked",
            subject=plan_id,
            payload={"reason": "attempt_physical_failover_rejected"},
            now=now,
        )
        self._store.enqueue_outbox_only((blocked,))
        raise PermissionError("physical_failover_blocked")

    # --- HA health projection (P7-A5) -------------------------------------

    def project_ha_health(
        self,
        *,
        control_plane_id: str,
        node_count_observed: int,
        independent_watchdog_ok: bool | None = None,
        multi_node_evidence: bool = False,
        evidence_ids: Sequence[str] | None = None,
        now: float | None = None,
        _fail_after_state: bool | None = None,
    ) -> HaHealthProjection:
        if multi_node_evidence and node_count_observed >= 2:
            cluster_status = "multi_node_observed"
        else:
            cluster_status = "not_configured"
            multi_node_evidence = False

        projection = HaHealthProjection(
            id=_id("ha"),
            control_plane_id=control_plane_id,
            cluster_control_plane=cluster_status,  # type: ignore[arg-type]
            node_count_observed=node_count_observed,
            independent_watchdog_ok=independent_watchdog_ok,
            multi_node_evidence=multi_node_evidence,
            ha_complete=False,
            observed_at=time.time() if now is None else float(now),
            evidence_ids=tuple(evidence_ids or ()),
        )
        events = (
            self._event(
                type="ha.cluster_projection",
                subject=control_plane_id,
                payload={
                    "cluster_control_plane": projection.cluster_control_plane,
                    "node_count_observed": projection.node_count_observed,
                    "ha_complete": False,
                    "watchdog_alone_insufficient": True,
                },
                now=now,
            ),
        )
        crash = self._fail_after_state if _fail_after_state is None else bool(_fail_after_state)
        return self._store.record_projection_with_outbox(
            projection, events, _fail_after_state=crash
        )

    # --- site-agent posture (P7-A4) ---------------------------------------

    def record_site_agent_posture(
        self,
        *,
        agent_id: str,
        site_id: str,
        hmac_verified: bool,
        nonce_accepted: bool,
        archive_snapshot_quality: str,
        latest_snapshot_quality: str,
        write_authority: bool = False,
        command_receiver_enabled: bool = False,
        now: float | None = None,
        _fail_after_state: bool | None = None,
    ) -> SiteAgentPosture:
        if write_authority or command_receiver_enabled:
            raise ValueError("site_agent_write_authority_forbidden")
        posture = SiteAgentPosture(
            id=_id("sap"),
            agent_id=agent_id,
            site_id=site_id,
            write_authority=False,
            hmac_verified=bool(hmac_verified),
            nonce_accepted=bool(nonce_accepted),
            archive_snapshot_quality=archive_snapshot_quality,
            latest_snapshot_quality=latest_snapshot_quality,
            command_receiver_enabled=False,
            observed_at=time.time() if now is None else float(now),
        )
        crash = self._fail_after_state if _fail_after_state is None else bool(_fail_after_state)
        return self._store.record_posture_with_outbox(
            posture, (), _fail_after_state=crash
        )

    # --- runbook-as-code bind (P7-A7) -------------------------------------

    def bind_runbook(
        self,
        *,
        runbook_id: str,
        tip_sha: str,
        artifact_digest: str,
        expected_tip_sha: str,
        expected_artifact_digest: str,
        evidence_ids: Sequence[str] | None = None,
        now: float | None = None,
        _fail_after_state: bool | None = None,
    ) -> DrRunbookBinding:
        tip_ok = tip_sha.lower() == expected_tip_sha.lower()
        digest_ok = artifact_digest.lower() == expected_artifact_digest.lower()
        if tip_ok and digest_ok:
            status = "bound"
            event_type = "runbook.bind_verified"
        else:
            status = "mismatch"
            event_type = "runbook.bind_mismatch"
        binding = DrRunbookBinding(
            id=_id("rb"),
            runbook_id=runbook_id,
            tip_sha=tip_sha,
            artifact_digest=artifact_digest,
            expected_tip_sha=expected_tip_sha,
            expected_artifact_digest=expected_artifact_digest,
            status=status,  # type: ignore[arg-type]
            observed_at=time.time() if now is None else float(now),
            evidence_ids=tuple(evidence_ids or ()),
        )
        events = (
            self._event(
                type=event_type,
                subject=runbook_id,
                payload={
                    "status": status,
                    "tip_sha": tip_sha.lower(),
                    "artifact_digest": artifact_digest.lower(),
                    "fail_closed": status != "bound",
                },
                now=now,
            ),
        )
        crash = self._fail_after_state if _fail_after_state is None else bool(_fail_after_state)
        stored = self._store.record_binding_with_outbox(
            binding, events, _fail_after_state=crash
        )
        if status == "mismatch":
            raise ValueError("runbook_bind_mismatch")
        return stored

    # --- honesty / snapshot -----------------------------------------------

    def blocked_surfaces(self, *, now: float | None = None) -> tuple[DrSliceStatus, ...]:
        return dependency_blocked_dr_statuses(now=now)

    def refuse_twin_site_loss_sim(
        self,
        *,
        scenario_id: str,
        evidence_ids: Sequence[str] | None = None,
        now: float | None = None,
    ) -> DependencyBlockedContract:
        return dependency_blocked_contract(
            surface="twin_site_loss_sim_library",
            scenario_id=scenario_id,
            evidence_ids=evidence_ids,
            now=now,
        )

    def refuse_rehearsal_memory_retrieve(
        self,
        *,
        scenario_id: str | None = None,
        evidence_ids: Sequence[str] | None = None,
        now: float | None = None,
    ) -> DependencyBlockedContract:
        return dependency_blocked_contract(
            surface="rehearsal_outcome_memory_retrieve",
            scenario_id=scenario_id,
            evidence_ids=evidence_ids,
            now=now,
        )

    def refuse_post_restore_heal_verify(
        self,
        *,
        scenario_id: str | None = None,
        evidence_ids: Sequence[str] | None = None,
        now: float | None = None,
    ) -> DependencyBlockedContract:
        return dependency_blocked_contract(
            surface="post_restore_heal_verify_hooks",
            scenario_id=scenario_id,
            evidence_ids=evidence_ids,
            now=now,
        )

    def snapshot(self, *, now: float | None = None) -> DisasterRecoverySnapshot:
        backups = tuple(self._store.list_backups(limit=50))
        rehearsals = tuple(self._store.list_rehearsals(limit=50))
        ha = self._store.latest_projection()
        pending = self.drain_pending_events()
        return DisasterRecoverySnapshot(
            backups=backups,
            rehearsals=rehearsals,
            failover_plans=(),
            ha_projection=ha,
            runbook_bindings=(),
            site_postures=(),
            blocked_surfaces=self.blocked_surfaces(now=now),
            pending_events=pending,
            transactional_outbox=True,
        )


def disaster_recovery_feature_honesty() -> Mapping[str, str]:
    """Hermetic ACCEPTED vs DEPENDENCY_BLOCKED vs BLOCKED honesty map.

    Phase 2 Final PASS + CI warrant hermetic slice ACCEPTED. INT-005 adds
    durable transactional outbox; production/Exact/physical remain NO-GO.
    """
    return {
        "backup_restore_contracts": "ACCEPTED",
        "failover_planner_planning_only": "ACCEPTED",
        "ha_health_projection": "ACCEPTED",
        "runbook_as_code_bind": "ACCEPTED",
        "site_agent_observe_posture": "ACCEPTED",
        "eda_event_envelopes_backup_restore_site": "ACCEPTED",
        "transactional_dr_outbox": "IMPLEMENTED",
        "isolated_restore_rehearsal": "IMPLEMENTED",
        "dr_outbox_drain_fencing": "IMPLEMENTED",
        "event_bus_composition": "WIRED",
        "legacy_cross_site_dr": "PARALLEL_NOT_PHASE7_AUTHORITY",
        "legacy_sqlite_backup": "PARALLEL_NOT_PHASE7_AUTHORITY",
        "twin_site_loss_sim_library": "DEPENDENCY_BLOCKED",
        "rehearsal_outcome_memory_retrieve": "DEPENDENCY_BLOCKED",
        "post_restore_heal_verify_hooks": "DEPENDENCY_BLOCKED",
        "physical_failover_execution": "BLOCKED",
        "production_restore_authorization": "BLOCKED",
        "site_agent_write_authority": "BLOCKED",
        "live_nuc_dr_readiness_claim": "BLOCKED",
        "phase7_overall": "PARTIAL",
        "phase7_hermetic_acceptance": "ACCEPTED",
        "production_acceptance": "NO-GO",
    }
