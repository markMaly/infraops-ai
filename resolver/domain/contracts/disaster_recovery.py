"""JARVIS 3.0 Phase 7 — Disaster Recovery & HA domain contracts.

Fail-closed, advisory-only. Physical failover and production restore are never
authorized from these types. Cluster HA stays ``not_configured`` until real
multi-node evidence is supplied. Twin site-loss sims and rehearsal-memory
learning remain DEPENDENCY_BLOCKED honesty markers (Phases 3 / 4 / 6).
"""
from __future__ import annotations

import hashlib
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Sequence

DR_SCHEMA_VERSION = "jarvis-dr-ha-v1"

Authority = Literal["none"]
EvidenceClass = Literal[
    "synthetic",
    "hermetic",
    "observed",
    "enrolled",
    "unavailable",
    "policy",
    "unknown",
]
BackupStatus = Literal["verified", "tampered", "missing", "unavailable", "rejected"]
RehearsalMode = Literal["report_only", "stage_private"]
FailoverMode = Literal["planning_only"]
ClusterCpStatus = Literal["not_configured", "multi_node_observed"]
SiteConnectivity = Literal["available", "unavailable", "degraded", "unknown"]
SliceReadiness = Literal[
    "READY",
    "IMPLEMENTED",
    "VERIFIED",
    "ACCEPTED",
    "DEPENDENCY_BLOCKED",
    "BLOCKED",
    "PARTIAL",
]
RunbookBindStatus = Literal["bound", "mismatch", "missing", "rejected"]
BlockedGate = Literal["phase3_twin", "phase4_memory", "phase6_self_heal"]

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_SHA256 = re.compile(r"[a-f0-9]{64}")
_TIP_SHA = re.compile(r"[a-f0-9]{40,64}")

_EVIDENCE = frozenset(
    ("synthetic", "hermetic", "observed", "enrolled", "unavailable", "policy", "unknown")
)
_BACKUP_STATUS = frozenset(("verified", "tampered", "missing", "unavailable", "rejected"))
_SITE_CONN = frozenset(("available", "unavailable", "degraded", "unknown"))
_CLUSTER = frozenset(("not_configured", "multi_node_observed"))
_RUNBOOK = frozenset(("bound", "mismatch", "missing", "rejected"))

# Honest readiness for slices that cannot claim green without later phase exits.
DEPENDENCY_BLOCKED_DR_SURFACES: Mapping[str, SliceReadiness] = {
    "twin_site_loss_sim_library": "DEPENDENCY_BLOCKED",  # Phase 3
    "rehearsal_outcome_memory_retrieve": "DEPENDENCY_BLOCKED",  # Phase 4
    "post_restore_heal_verify_hooks": "DEPENDENCY_BLOCKED",  # Phase 6
    "physical_failover_execution": "BLOCKED",
    "production_restore_authorization": "BLOCKED",
    "site_agent_write_authority": "BLOCKED",
    "live_nuc_dr_readiness_claim": "BLOCKED",
}

# Legacy production DR/backup surfaces remain parallel. Phase 7 is not their authority.
LEGACY_PARALLEL_DR_SURFACES = (
    "resolver.cross_site_dr",
    "resolver.cross_site_connectivity",
    "scripts.sqlite_backup",
    "scripts.sqlite_backup_job",
)

DR_EVENT_TYPES = (
    "backup.artifact_verified",
    "backup.artifact_tampered",
    "backup.ledger_recorded",
    "restore_rehearsal.report_emitted",
    "restore_rehearsal.prod_restore_blocked",
    "site.connectivity_observed",
    "site.connectivity_unavailable",
    "ha.cluster_projection",
    "failover.plan_emitted",
    "failover.physical_blocked",
    "runbook.bind_verified",
    "runbook.bind_mismatch",
)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _require_id(name: str, value: str) -> str:
    text = str(value or "").strip()
    if not text or not _ID.fullmatch(text):
        raise ValueError(f"{name}_invalid")
    return text


def _require_nonempty(name: str, value: str, *, max_len: int = 512) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{name}_required")
    if len(text) > max_len:
        raise ValueError(f"{name}_too_long")
    return text


def _require_sha256(name: str, value: str) -> str:
    text = str(value or "").strip().lower()
    if not _SHA256.fullmatch(text):
        raise ValueError(f"{name}_invalid")
    return text


def _require_tip_sha(name: str, value: str) -> str:
    text = str(value or "").strip().lower()
    if not _TIP_SHA.fullmatch(text):
        raise ValueError(f"{name}_invalid")
    return text


def _require_evidence_class(value: str) -> EvidenceClass:
    if value not in _EVIDENCE:
        raise ValueError("evidence_class_invalid")
    return value  # type: ignore[return-value]


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:
        raise ValueError("timestamp_invalid")
    return stamp


def _tuple_ids(values: Sequence[str] | None) -> tuple[str, ...]:
    if values is None:
        return ()
    out: list[str] = []
    for item in values:
        out.append(_require_id("evidence_id", item))
        if len(out) > 64:
            raise ValueError("evidence_ids_too_many")
    return tuple(out)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class DrFailure:
    """Typed failure — never silent empty success."""

    code: str
    message: str
    retryable: bool = False
    detail: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "code", _require_nonempty("code", self.code, max_len=128))
        object.__setattr__(self, "message", _require_nonempty("message", self.message, max_len=1024))


@dataclass(frozen=True)
class BackupArtifact:
    """Hashed backup artifact identity — integrity only, not DR-ready proof."""

    id: str
    artifact_id: str
    source_label: str
    content_sha256: str
    manifest_sha256: str
    size_bytes: int
    created_at: float = field(default_factory=time.time)
    status: BackupStatus = "verified"
    evidence_ids: tuple[str, ...] = ()
    evidence_class: EvidenceClass = "hermetic"
    authority: Authority = "none"
    schema_version: str = DR_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    claims_dr_ready: bool = False
    failure: DrFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "artifact_id", _require_id("artifact_id", self.artifact_id))
        object.__setattr__(
            self, "source_label", _require_nonempty("source_label", self.source_label, max_len=128)
        )
        object.__setattr__(
            self, "content_sha256", _require_sha256("content_sha256", self.content_sha256)
        )
        object.__setattr__(
            self, "manifest_sha256", _require_sha256("manifest_sha256", self.manifest_sha256)
        )
        if type(self.size_bytes) is not int or self.size_bytes < 0:
            raise ValueError("size_bytes_invalid")
        object.__setattr__(self, "created_at", _ts(self.created_at))
        if self.status not in _BACKUP_STATUS:
            raise ValueError("backup_status_invalid")
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.authority != "none":
            raise ValueError("dr_authority_must_be_none")
        if self.authorizes_physical_execution:
            raise ValueError("dr_physical_execution_forbidden")
        if self.claims_dr_ready:
            raise ValueError("backup_cannot_claim_dr_ready")
        if self.schema_version != DR_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class RestoreRehearsalReport:
    """Private-stage restore rehearsal — report only; never prod restore."""

    id: str
    rehearsal_id: str
    artifact_id: str
    mode: RehearsalMode
    report_sha256: str
    staged_privately: bool
    production_paths_touched: bool
    services_started: bool
    observed_at: float = field(default_factory=time.time)
    evidence_ids: tuple[str, ...] = ()
    evidence_class: EvidenceClass = "hermetic"
    authority: Authority = "none"
    schema_version: str = DR_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    production_authorized: bool = False
    requires_operator_review: bool = True
    failure: DrFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "rehearsal_id", _require_id("rehearsal_id", self.rehearsal_id))
        object.__setattr__(self, "artifact_id", _require_id("artifact_id", self.artifact_id))
        if self.mode not in ("report_only", "stage_private"):
            raise ValueError("rehearsal_mode_invalid")
        object.__setattr__(self, "report_sha256", _require_sha256("report_sha256", self.report_sha256))
        if self.production_paths_touched:
            raise ValueError("rehearsal_must_not_touch_prod_paths")
        if self.services_started:
            raise ValueError("rehearsal_must_not_start_services")
        if not self.staged_privately and self.mode == "stage_private":
            raise ValueError("stage_private_requires_private_stage")
        if self.production_authorized:
            raise ValueError("rehearsal_production_authorization_forbidden")
        if self.authorizes_physical_execution:
            raise ValueError("dr_physical_execution_forbidden")
        if self.authority != "none":
            raise ValueError("dr_authority_must_be_none")
        if not self.requires_operator_review:
            raise ValueError("rehearsal_requires_operator_review")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.schema_version != DR_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class FailoverPlan:
    """Cross-site failover planner — planning only; physical failover blocked."""

    id: str
    plan_id: str
    primary_site: str
    secondary_site: str
    mode: FailoverMode
    secondary_capacity_sufficient: bool
    connectivity: SiteConnectivity
    rpo_advisory_seconds: int | None
    rto_advisory_seconds: int | None
    ready_for_failover: bool
    failover_enabled: bool
    restoration_planning_only: bool
    observed_at: float = field(default_factory=time.time)
    missing_capabilities: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    evidence_class: EvidenceClass = "hermetic"
    authority: Authority = "none"
    schema_version: str = DR_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    physical_failover_blocked: bool = True
    failure: DrFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "plan_id", _require_id("plan_id", self.plan_id))
        object.__setattr__(self, "primary_site", _require_id("primary_site", self.primary_site))
        object.__setattr__(self, "secondary_site", _require_id("secondary_site", self.secondary_site))
        if self.primary_site == self.secondary_site:
            raise ValueError("failover_sites_must_differ")
        if self.mode != "planning_only":
            raise ValueError("failover_mode_must_be_planning_only")
        if self.connectivity not in _SITE_CONN:
            raise ValueError("connectivity_invalid")
        if self.rpo_advisory_seconds is not None:
            if type(self.rpo_advisory_seconds) is not int or self.rpo_advisory_seconds < 0:
                raise ValueError("rpo_advisory_invalid")
        if self.rto_advisory_seconds is not None:
            if type(self.rto_advisory_seconds) is not int or self.rto_advisory_seconds < 0:
                raise ValueError("rto_advisory_invalid")
        if self.failover_enabled:
            raise ValueError("physical_failover_must_stay_disabled")
        if not self.restoration_planning_only:
            raise ValueError("failover_must_be_planning_only")
        if not self.physical_failover_blocked:
            raise ValueError("physical_failover_must_be_blocked")
        if self.authorizes_physical_execution:
            raise ValueError("dr_physical_execution_forbidden")
        if self.authority != "none":
            raise ValueError("dr_authority_must_be_none")
        # Honesty: unavailable connectivity can never invent ready_for_failover.
        if self.connectivity == "unavailable" and self.ready_for_failover:
            raise ValueError("unavailable_site_cannot_be_failover_ready")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        caps: list[str] = []
        for item in self.missing_capabilities:
            caps.append(_require_nonempty("capability", item, max_len=64))
            if len(caps) > 32:
                raise ValueError("missing_capabilities_too_many")
        object.__setattr__(self, "missing_capabilities", tuple(caps))
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.schema_version != DR_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class HaHealthProjection:
    """HA health projection — never claims HA complete from single-node watchdog."""

    id: str
    control_plane_id: str
    cluster_control_plane: ClusterCpStatus
    node_count_observed: int
    independent_watchdog_ok: bool | None
    multi_node_evidence: bool
    ha_complete: bool
    observed_at: float = field(default_factory=time.time)
    evidence_ids: tuple[str, ...] = ()
    evidence_class: EvidenceClass = "hermetic"
    authority: Authority = "none"
    schema_version: str = DR_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    failure: DrFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(
            self, "control_plane_id", _require_id("control_plane_id", self.control_plane_id)
        )
        if self.cluster_control_plane not in _CLUSTER:
            raise ValueError("cluster_control_plane_invalid")
        if type(self.node_count_observed) is not int or self.node_count_observed < 0:
            raise ValueError("node_count_invalid")
        if self.ha_complete:
            raise ValueError("ha_complete_forbidden_without_acceptance")
        if self.cluster_control_plane == "multi_node_observed":
            if not self.multi_node_evidence or self.node_count_observed < 2:
                raise ValueError("multi_node_requires_evidence")
        if self.cluster_control_plane == "not_configured" and self.multi_node_evidence:
            raise ValueError("not_configured_contradicts_multi_node_evidence")
        # Single-node watchdog alone must never promote cluster status.
        if (
            self.independent_watchdog_ok is True
            and self.node_count_observed <= 1
            and self.cluster_control_plane != "not_configured"
        ):
            raise ValueError("single_node_watchdog_cannot_configure_cluster")
        if self.authorizes_physical_execution:
            raise ValueError("dr_physical_execution_forbidden")
        if self.authority != "none":
            raise ValueError("dr_authority_must_be_none")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.schema_version != DR_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class DrRunbookBinding:
    """Runbook-as-code tip SHA + artifact digest bind — fail-closed on mismatch."""

    id: str
    runbook_id: str
    tip_sha: str
    artifact_digest: str
    expected_tip_sha: str
    expected_artifact_digest: str
    status: RunbookBindStatus
    observed_at: float = field(default_factory=time.time)
    evidence_ids: tuple[str, ...] = ()
    evidence_class: EvidenceClass = "hermetic"
    authority: Authority = "none"
    schema_version: str = DR_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    failure: DrFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "runbook_id", _require_id("runbook_id", self.runbook_id))
        object.__setattr__(self, "tip_sha", _require_tip_sha("tip_sha", self.tip_sha))
        object.__setattr__(
            self, "artifact_digest", _require_sha256("artifact_digest", self.artifact_digest)
        )
        object.__setattr__(
            self, "expected_tip_sha", _require_tip_sha("expected_tip_sha", self.expected_tip_sha)
        )
        object.__setattr__(
            self,
            "expected_artifact_digest",
            _require_sha256("expected_artifact_digest", self.expected_artifact_digest),
        )
        if self.status not in _RUNBOOK:
            raise ValueError("runbook_bind_status_invalid")
        tip_ok = self.tip_sha == self.expected_tip_sha
        digest_ok = self.artifact_digest == self.expected_artifact_digest
        if self.status == "bound" and not (tip_ok and digest_ok):
            raise ValueError("bound_requires_matching_digests")
        if self.status == "mismatch" and tip_ok and digest_ok:
            raise ValueError("mismatch_requires_digest_delta")
        if self.authorizes_physical_execution:
            raise ValueError("dr_physical_execution_forbidden")
        if self.authority != "none":
            raise ValueError("dr_authority_must_be_none")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.schema_version != DR_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class SiteAgentPosture:
    """Observe-only site-agent posture — write_authority stays false."""

    id: str
    agent_id: str
    site_id: str
    write_authority: bool
    hmac_verified: bool
    nonce_accepted: bool
    archive_snapshot_quality: str
    latest_snapshot_quality: str
    command_receiver_enabled: bool
    observed_at: float = field(default_factory=time.time)
    evidence_class: EvidenceClass = "hermetic"
    authority: Authority = "none"
    schema_version: str = DR_SCHEMA_VERSION
    authorizes_physical_execution: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "agent_id", _require_id("agent_id", self.agent_id))
        object.__setattr__(self, "site_id", _require_id("site_id", self.site_id))
        if self.write_authority:
            raise ValueError("site_agent_write_authority_forbidden")
        if self.command_receiver_enabled:
            raise ValueError("site_agent_command_receiver_forbidden")
        for name, value in (
            ("archive_snapshot_quality", self.archive_snapshot_quality),
            ("latest_snapshot_quality", self.latest_snapshot_quality),
        ):
            object.__setattr__(self, name, _require_nonempty(name, value, max_len=64))
        if self.authorizes_physical_execution:
            raise ValueError("dr_physical_execution_forbidden")
        if self.authority != "none":
            raise ValueError("dr_authority_must_be_none")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.schema_version != DR_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class DrSliceStatus:
    """Honesty row for READY vs DEPENDENCY_BLOCKED vs BLOCKED surfaces."""

    surface: str
    readiness: SliceReadiness
    reason: str
    authority: Authority = "none"
    observed_at: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        object.__setattr__(self, "surface", _require_nonempty("surface", self.surface, max_len=128))
        if self.readiness not in (
            "READY",
            "IMPLEMENTED",
            "VERIFIED",
            "ACCEPTED",
            "DEPENDENCY_BLOCKED",
            "BLOCKED",
            "PARTIAL",
        ):
            raise ValueError("slice_readiness_invalid")
        object.__setattr__(self, "reason", _require_nonempty("reason", self.reason, max_len=512))
        if self.authority != "none":
            raise ValueError("dr_authority_must_be_none")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))


@dataclass(frozen=True)
class DependencyBlockedContract:
    """Typed adapter for slices that must wait on prior phase exit PASS.

    Never fabricates twin sims, memory retrieves, or heal verifies. Callers may
    only observe ``DEPENDENCY_BLOCKED`` honesty — execution stays refuse-closed.
    """

    id: str
    surface: str
    gate: BlockedGate
    readiness: SliceReadiness
    reason: str
    scenario_id: str | None = None
    evidence_ids: tuple[str, ...] = ()
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    schema_version: str = DR_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    simulation_executed: bool = False
    memory_retrieved: bool = False
    heal_verify_executed: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "surface", _require_nonempty("surface", self.surface, max_len=128))
        if self.gate not in ("phase3_twin", "phase4_memory", "phase6_self_heal"):
            raise ValueError("blocked_gate_invalid")
        if self.readiness != "DEPENDENCY_BLOCKED":
            raise ValueError("dependency_contract_must_stay_blocked")
        object.__setattr__(self, "reason", _require_nonempty("reason", self.reason, max_len=512))
        if self.scenario_id is not None:
            object.__setattr__(self, "scenario_id", _require_id("scenario_id", self.scenario_id))
        object.__setattr__(self, "evidence_ids", _tuple_ids(self.evidence_ids))
        if self.simulation_executed or self.memory_retrieved or self.heal_verify_executed:
            raise ValueError("dependency_blocked_surface_must_not_execute")
        if self.authorizes_physical_execution:
            raise ValueError("dr_physical_execution_forbidden")
        if self.authority != "none":
            raise ValueError("dr_authority_must_be_none")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.schema_version != DR_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


_BLOCKED_GATE_BY_SURFACE: Mapping[str, BlockedGate] = {
    "twin_site_loss_sim_library": "phase3_twin",
    "rehearsal_outcome_memory_retrieve": "phase4_memory",
    "post_restore_heal_verify_hooks": "phase6_self_heal",
}


def dependency_blocked_contract(
    *,
    surface: str,
    scenario_id: str | None = None,
    evidence_ids: Sequence[str] | None = None,
    now: float | None = None,
) -> DependencyBlockedContract:
    """Build a refuse-closed adapter for a DEPENDENCY_BLOCKED Phase 7 surface."""
    gate = _BLOCKED_GATE_BY_SURFACE.get(surface)
    if gate is None:
        raise ValueError("surface_not_dependency_blocked")
    return DependencyBlockedContract(
        id=_new_id("dbc"),
        surface=surface,
        gate=gate,
        readiness="DEPENDENCY_BLOCKED",
        reason=f"{surface} refuses until {gate} exit PASS",
        scenario_id=scenario_id,
        evidence_ids=_tuple_ids(evidence_ids),
        observed_at=_ts(now),
    )


def new_backup_artifact(
    *,
    artifact_id: str,
    source_label: str,
    content: bytes,
    manifest: bytes,
    evidence_ids: Sequence[str] | None = None,
    evidence_class: EvidenceClass = "hermetic",
    now: float | None = None,
) -> BackupArtifact:
    """Build a verified artifact from content + independent manifest bytes."""
    if not isinstance(content, (bytes, bytearray)) or not content:
        raise ValueError("content_required")
    if not isinstance(manifest, (bytes, bytearray)) or not manifest:
        raise ValueError("manifest_required")
    return BackupArtifact(
        id=_new_id("bak"),
        artifact_id=artifact_id,
        source_label=source_label,
        content_sha256=sha256_hex(bytes(content)),
        manifest_sha256=sha256_hex(bytes(manifest)),
        size_bytes=len(content),
        created_at=_ts(now),
        status="verified",
        evidence_ids=_tuple_ids(evidence_ids),
        evidence_class=evidence_class,
    )


def verify_backup_artifact(
    artifact: BackupArtifact,
    *,
    content: bytes,
    expected_manifest_sha256: str,
) -> BackupArtifact:
    """Re-verify content + independent manifest digest; fail closed on tamper."""
    expected = _require_sha256("expected_manifest_sha256", expected_manifest_sha256)
    content_digest = sha256_hex(bytes(content))
    if content_digest != artifact.content_sha256 or expected != artifact.manifest_sha256:
        return BackupArtifact(
            id=artifact.id,
            artifact_id=artifact.artifact_id,
            source_label=artifact.source_label,
            content_sha256=artifact.content_sha256,
            manifest_sha256=artifact.manifest_sha256,
            size_bytes=artifact.size_bytes,
            created_at=artifact.created_at,
            status="tampered",
            evidence_ids=artifact.evidence_ids,
            evidence_class=artifact.evidence_class,
            failure=DrFailure(
                code="backup_tampered",
                message="content or independent manifest digest mismatch",
                detail={
                    "observed_content_sha256": content_digest,
                    "expected_manifest_sha256": expected,
                },
            ),
        )
    return artifact


def dependency_blocked_dr_statuses(*, now: float | None = None) -> tuple[DrSliceStatus, ...]:
    stamp = _ts(now)
    rows: list[DrSliceStatus] = []
    for surface, readiness in DEPENDENCY_BLOCKED_DR_SURFACES.items():
        if readiness == "DEPENDENCY_BLOCKED":
            reason = f"{surface} waits on prior phase exit PASS"
        else:
            reason = f"{surface} blocked — no physical/prod authorization in Phase 7 draft"
        rows.append(
            DrSliceStatus(
                surface=surface,
                readiness=readiness,
                reason=reason,
                observed_at=stamp,
            )
        )
    return tuple(rows)
