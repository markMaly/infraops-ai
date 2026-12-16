"""Phase 7 Disaster Recovery & HA use cases — advisory orchestration.

Preserves EDA event envelopes via ``infrastructure_event`` (no second bus).
Physical failover, production restore, and site-agent writes stay blocked.
"""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from resolver.application.ports.disaster_recovery import DisasterRecoveryStorePort
from resolver.domain.contracts.disaster_recovery import (
    DR_EVENT_TYPES,
    DR_SCHEMA_VERSION,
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


class DisasterRecoveryService:
    """Application service for Phase 7 READY DR/HA paths."""

    def __init__(self, store: DisasterRecoveryStorePort):
        self._store = store
        self._pending_events: list[InfrastructureEvent] = []

    def drain_pending_events(self) -> tuple[InfrastructureEvent, ...]:
        """Return and clear event envelopes for outbox/UoW publishers."""
        events = tuple(self._pending_events)
        self._pending_events.clear()
        return events

    def _emit(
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
        event = infrastructure_event(
            type=type,
            source="phase7.disaster_recovery",
            subject=subject,
            observed_at=now,
            evidence_class=evidence_class,  # type: ignore[arg-type]
            authority="none",
            payload=dict(payload or {}),
            provenance={"schema": DR_SCHEMA_VERSION, "physical_failover_blocked": True},
        )
        self._pending_events.append(event)
        return event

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
    ) -> BackupArtifact:
        artifact = new_backup_artifact(
            artifact_id=artifact_id,
            source_label=source_label,
            content=content,
            manifest=manifest,
            evidence_ids=evidence_ids,
            now=now,
        )
        stored = self._store.record_backup(artifact)
        self._emit(
            type="backup.ledger_recorded",
            subject=artifact.artifact_id,
            payload={
                "content_sha256": artifact.content_sha256,
                "manifest_sha256": artifact.manifest_sha256,
                "status": artifact.status,
                "claims_dr_ready": False,
            },
            now=now,
        )
        self._emit(
            type="backup.artifact_verified",
            subject=artifact.artifact_id,
            payload={"content_sha256": artifact.content_sha256},
            now=now,
        )
        return stored

    def verify_backup_integrity(
        self,
        *,
        artifact_id: str,
        content: bytes,
        expected_manifest_sha256: str,
        now: float | None = None,
    ) -> BackupArtifact:
        existing = self._store.get_backup(artifact_id)
        if existing is None:
            raise ValueError("backup_artifact_missing")
        checked = verify_backup_artifact(
            existing,
            content=content,
            expected_manifest_sha256=expected_manifest_sha256,
        )
        stored = self._store.record_backup(checked)
        event_type = (
            "backup.artifact_tampered"
            if checked.status == "tampered"
            else "backup.artifact_verified"
        )
        self._emit(
            type=event_type,
            subject=artifact_id,
            payload={
                "status": checked.status,
                "content_sha256": checked.content_sha256,
                "manifest_sha256": checked.manifest_sha256,
            },
            now=now,
        )
        return stored

    # --- restore rehearsal (P7-A2) ----------------------------------------

    def emit_restore_rehearsal_report(
        self,
        *,
        artifact_id: str,
        report_body: Mapping[str, Any],
        mode: str = "report_only",
        evidence_ids: Sequence[str] | None = None,
        now: float | None = None,
    ) -> RestoreRehearsalReport:
        if mode not in ("report_only", "stage_private"):
            raise ValueError("rehearsal_mode_invalid")
        # Fail closed if caller tries to smuggle production authorization.
        if report_body.get("production_authorized") is True:
            self._emit(
                type="restore_rehearsal.prod_restore_blocked",
                subject=artifact_id,
                payload={"reason": "production_authorized_flag"},
                now=now,
            )
            raise ValueError("rehearsal_production_authorization_forbidden")
        if report_body.get("services_started") is True:
            self._emit(
                type="restore_rehearsal.prod_restore_blocked",
                subject=artifact_id,
                payload={"reason": "services_started"},
                now=now,
            )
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
            staged_privately=(mode == "stage_private"),
            production_paths_touched=False,
            services_started=False,
            observed_at=time.time() if now is None else float(now),
            evidence_ids=tuple(evidence_ids or ()),
        )
        stored = self._store.record_rehearsal(report)
        self._emit(
            type="restore_rehearsal.report_emitted",
            subject=report.rehearsal_id,
            payload={
                "artifact_id": artifact_id,
                "report_sha256": report.report_sha256,
                "production_authorized": False,
                "services_started": False,
            },
            now=now,
        )
        return stored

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
    ) -> FailoverPlan:
        # Never invent green DR when remote site is unavailable.
        if connectivity == "unavailable":
            ready = False
            self._emit(
                type="site.connectivity_unavailable",
                subject=secondary_site,
                payload={"plan_id": plan_id, "fabricated_dr_green": False},
                evidence_class="unavailable",
                now=now,
            )
        else:
            ready = bool(
                secondary_capacity_sufficient
                and connectivity in ("available", "degraded")
                and not missing_capabilities
            )
            self._emit(
                type="site.connectivity_observed",
                subject=secondary_site,
                payload={"plan_id": plan_id, "connectivity": connectivity},
                now=now,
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
        stored = self._store.record_plan(plan)
        self._emit(
            type="failover.plan_emitted",
            subject=plan_id,
            payload={
                "ready_for_failover": plan.ready_for_failover,
                "failover_enabled": False,
                "physical_failover_blocked": True,
                "restoration_planning_only": True,
            },
            now=now,
        )
        self._emit(
            type="failover.physical_blocked",
            subject=plan_id,
            payload={"reason": "phase7_draft_blocks_physical_failover"},
            now=now,
        )
        return stored

    def attempt_physical_failover(self, *, plan_id: str, now: float | None = None) -> None:
        """Hard block — physical failover is never executable from this service."""
        self._emit(
            type="failover.physical_blocked",
            subject=plan_id,
            payload={"reason": "attempt_physical_failover_rejected"},
            now=now,
        )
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
    ) -> HaHealthProjection:
        # Honesty: single-node watchdog alone → cluster stays not_configured.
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
        stored = self._store.record_projection(projection)
        self._emit(
            type="ha.cluster_projection",
            subject=control_plane_id,
            payload={
                "cluster_control_plane": projection.cluster_control_plane,
                "node_count_observed": projection.node_count_observed,
                "ha_complete": False,
                "watchdog_alone_insufficient": True,
            },
            now=now,
        )
        return stored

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
        return self._store.record_posture(posture)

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
        stored = self._store.record_binding(binding)
        self._emit(
            type=event_type,
            subject=runbook_id,
            payload={
                "status": status,
                "tip_sha": tip_sha.lower(),
                "artifact_digest": artifact_digest.lower(),
                "fail_closed": status != "bound",
            },
            now=now,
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
        """P7-A6 adapter — refuse until Phase 3 twin exit PASS; never invent sims."""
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
        """Rehearsal learning adapter — refuse until Phase 4 memory exit PASS."""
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
        """Post-restore heal verify adapter — refuse until Phase 6 exit PASS."""
        return dependency_blocked_contract(
            surface="post_restore_heal_verify_hooks",
            scenario_id=scenario_id,
            evidence_ids=evidence_ids,
            now=now,
        )

    def snapshot(self, *, now: float | None = None) -> DisasterRecoverySnapshot:
        backups = tuple(self._store.list_backups(limit=50))
        rehearsals = tuple(self._store.list_rehearsals(limit=50))
        # Collect known plans from backups' related context — expose via ha + empty plans list.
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
        )


def disaster_recovery_feature_honesty() -> Mapping[str, str]:
    """Hermetic ACCEPTED vs DEPENDENCY_BLOCKED vs BLOCKED honesty map.

    Phase 2 Final PASS + CI 24/24 on tip ``e54637e`` warrant hermetic slice
    ACCEPTED. That is **not** live/NUC/production acceptance (still NO-GO).
    """
    return {
        "backup_restore_contracts": "ACCEPTED",
        "failover_planner_planning_only": "ACCEPTED",
        "ha_health_projection": "ACCEPTED",
        "runbook_as_code_bind": "ACCEPTED",
        "site_agent_observe_posture": "ACCEPTED",
        "eda_event_envelopes_backup_restore_site": "ACCEPTED",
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
