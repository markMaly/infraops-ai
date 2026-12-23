"""JARVIS 3.0 Phase 5 — Network Intelligence domain contracts.

Observe-first topology, WAN advisory, property-level config drift, and
hidden-problem honesty. Authority is always ``none``. Never Multi-WAN V10
overwrite, never full-config restore, never invent devices.

Twin path-loss / cascade-context and memory recurrence retrieve are typed
ports. When Phase 3 Twin / Phase 4 Memory contracts are wired they return
evidence-based results; otherwise they report honest unavailable.
"""
from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Sequence

NETWORK_SCHEMA_VERSION = "jarvis-network-v1"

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
ComposeStatus = Literal["ok", "partial", "unavailable", "unknown"]
DriftAction = Literal["advisory", "blocked", "unavailable"]
DependencyReadiness = Literal["ready", "partial", "blocked", "unavailable"]

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_EVIDENCE = frozenset(
    ("synthetic", "hermetic", "observed", "enrolled", "unavailable", "policy", "unknown")
)
_COMPOSE = frozenset(("ok", "partial", "unavailable", "unknown"))
_DRIFT_ACTION = frozenset(("advisory", "blocked", "unavailable"))
_DEP = frozenset(("ready", "partial", "blocked", "unavailable"))

KNOWN_SITES = frozenset(("bernolakovo", "malachov", "shared"))

# Property kinds allowed for JI-07 drift advisories (property-level only).
DRIFT_PROPERTY_KINDS = frozenset(
    (
        "firewall_rule",
        "vlan_membership",
        "bridge",
        "interface",
        "dns",
        "routing_rule",
        "routing_table",
        "queue",
    )
)

# Event type prefixes projected onto the Phase 2 SqliteEventBus (no second bus).
NETWORK_EVENT_TYPES = frozenset(
    (
        "network.topology_compose",
        "network.collector_observation",
        "wan.policy_brief",
        "wan.health_observation",
        "drift.property_advisory",
        "drift.observe",
        "hidden.problem_snapshot",
    )
)

# INT-002 integration surfaces — readiness is evidence-driven at runtime
# (ready | partial | unavailable), never unconditionally blocked forever.
INTEGRATION_SURFACES: tuple[str, ...] = (
    "twin_path_loss_sim",
    "twin_cascade_wan_context",
    "memory_drift_recurrence",
    "memory_wan_incident_retrieve",
    "network_dependency_rca",
)

# Back-compat alias — callers that still treat these as blocked gates.
DEPENDENCY_BLOCKED_SURFACES: Mapping[str, DependencyReadiness] = {
    surface: "unavailable" for surface in INTEGRATION_SURFACES
}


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


def _require_evidence(value: str) -> EvidenceClass:
    if value not in _EVIDENCE:
        raise ValueError("evidence_class_invalid")
    return value  # type: ignore[return-value]


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:
        raise ValueError("timestamp_invalid")
    return stamp


def _forbid_physical(*, authority: str, authorizes_physical_execution: bool, automatic_write: bool) -> None:
    if authority != "none":
        raise ValueError("network_authority_must_be_none")
    if authorizes_physical_execution or automatic_write:
        raise ValueError("network_physical_execution_forbidden")


@dataclass(frozen=True)
class NetworkNode:
    """Observed or enrolled network node — invent-refuse safe."""

    identity: str
    site_id: str | None = None
    kind: str = "unknown"
    status: str = "unknown"
    evidence_class: EvidenceClass = "unknown"
    invented_data: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "identity", _require_id("identity", self.identity))
        if self.site_id is not None:
            site = str(self.site_id).strip().lower()
            if site not in KNOWN_SITES:
                raise ValueError("site_id_unknown")
            object.__setattr__(self, "site_id", site)
        object.__setattr__(self, "kind", _require_nonempty("kind", self.kind, max_len=64))
        object.__setattr__(self, "status", _require_nonempty("status", self.status, max_len=64))
        object.__setattr__(self, "evidence_class", _require_evidence(self.evidence_class))
        if self.invented_data:
            raise ValueError("invented_nodes_forbidden")


@dataclass(frozen=True)
class NetworkLink:
    """Observed topology edge — never fabricates endpoints."""

    source: str
    target: str
    link_type: str = "unknown"
    status: str = "unknown"
    evidence_class: EvidenceClass = "unknown"
    invented_data: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "source", _require_id("source", self.source))
        object.__setattr__(self, "target", _require_id("target", self.target))
        if self.source == self.target:
            raise ValueError("link_self_loop")
        object.__setattr__(self, "link_type", _require_nonempty("link_type", self.link_type, max_len=64))
        object.__setattr__(self, "status", _require_nonempty("status", self.status, max_len=64))
        object.__setattr__(self, "evidence_class", _require_evidence(self.evidence_class))
        if self.invented_data:
            raise ValueError("invented_links_forbidden")


@dataclass(frozen=True)
class TopologyComposeResult:
    """Live-compose topology without inventing devices (P5-A4)."""

    sites: tuple[str, ...]
    nodes: tuple[NetworkNode, ...]
    links: tuple[NetworkLink, ...]
    missing_sites: tuple[str, ...] = ()
    status: ComposeStatus = "ok"
    reason: str = ""
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    execution_authorization: bool = False
    invented_data: bool = False
    schema_version: str = NETWORK_SCHEMA_VERSION
    feature: str = "JI-02"

    def __post_init__(self) -> None:
        sites = tuple(str(s).strip().lower() for s in self.sites)
        for site in sites:
            if site not in KNOWN_SITES:
                raise ValueError("site_id_unknown")
        object.__setattr__(self, "sites", sites)
        missing = tuple(str(s).strip().lower() for s in self.missing_sites)
        for site in missing:
            if site not in KNOWN_SITES:
                raise ValueError("missing_site_id_unknown")
        object.__setattr__(self, "missing_sites", missing)
        if self.status not in _COMPOSE:
            raise ValueError("compose_status_invalid")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        _forbid_physical(
            authority=self.authority,
            authorizes_physical_execution=self.execution_authorization,
            automatic_write=False,
        )
        if self.invented_data:
            raise ValueError("invented_topology_forbidden")
        if self.schema_version != NETWORK_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class WanPolicyAdvisory:
    """JI-06 WAN policy brief — advisory only; never overwrites Multi-WAN V10."""

    preferred_wan: str | None
    failover_wan: str | None
    active_wan: str | None
    policy_source: str
    claims: tuple[Mapping[str, Any], ...] = ()
    overwrites_multiwan_v10: bool = False
    authority: Authority = "none"
    execution_authorization: bool = False
    invented_data: bool = False
    physical_writes: bool = False
    observed_at: float = field(default_factory=time.time)
    schema_version: str = NETWORK_SCHEMA_VERSION
    feature: str = "JI-06"
    ok: bool = True

    def __post_init__(self) -> None:
        if self.overwrites_multiwan_v10:
            raise ValueError("multiwan_v10_overwrite_forbidden")
        if self.physical_writes:
            raise ValueError("wan_physical_writes_forbidden")
        object.__setattr__(
            self,
            "policy_source",
            _require_nonempty("policy_source", self.policy_source, max_len=64),
        )
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        _forbid_physical(
            authority=self.authority,
            authorizes_physical_execution=self.execution_authorization,
            automatic_write=False,
        )
        if self.schema_version != NETWORK_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")
        if self.feature != "JI-06":
            raise ValueError("wan_feature_must_be_ji06")


@dataclass(frozen=True)
class DriftPropertyAdvisory:
    """JI-07 property-level config drift advisory — never full-config restore."""

    device: str
    property_id: str
    kind: str
    observed: Any
    approved: Any
    action: DriftAction = "advisory"
    reason: str = ""
    full_config_overwrite: bool = False
    automatic_restore: bool = False
    authority: Authority = "none"
    execution_authorization: bool = False
    observed_at: float = field(default_factory=time.time)
    schema_version: str = NETWORK_SCHEMA_VERSION
    feature: str = "JI-07"

    def __post_init__(self) -> None:
        object.__setattr__(self, "device", _require_id("device", self.device))
        object.__setattr__(self, "property_id", _require_id("property_id", self.property_id))
        kind = str(self.kind or "").strip()
        if kind not in DRIFT_PROPERTY_KINDS:
            raise ValueError("drift_kind_unsupported")
        object.__setattr__(self, "kind", kind)
        if self.action not in _DRIFT_ACTION:
            raise ValueError("drift_action_invalid")
        if self.full_config_overwrite:
            raise ValueError("full_config_overwrite_forbidden")
        if self.automatic_restore:
            raise ValueError("automatic_restore_forbidden_in_phase5")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        _forbid_physical(
            authority=self.authority,
            authorizes_physical_execution=self.execution_authorization,
            automatic_write=self.automatic_restore,
        )
        if self.schema_version != NETWORK_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")
        if self.feature != "JI-07":
            raise ValueError("drift_feature_must_be_ji07")


@dataclass(frozen=True)
class HiddenProblemSurface:
    """JI-08 hidden problems — Grafana/collector down ≠ healthy zeros."""

    status: str
    problems: tuple[Mapping[str, Any], ...] = ()
    missing_monitoring_proposals: tuple[Mapping[str, Any], ...] = ()
    grafana_available: bool | None = None
    collector_available: bool | None = None
    fabricated: bool = False
    authority: Authority = "none"
    execution_authorization: bool = False
    observed_at: float = field(default_factory=time.time)
    schema_version: str = NETWORK_SCHEMA_VERSION
    feature: str = "JI-08"
    reason: str = ""

    def __post_init__(self) -> None:
        status = _require_nonempty("status", self.status, max_len=64)
        object.__setattr__(self, "status", status)
        if self.fabricated:
            raise ValueError("fabricated_hidden_problems_forbidden")
        if self.grafana_available is not None and type(self.grafana_available) is not bool:
            raise ValueError("grafana_available_invalid")
        if self.collector_available is not None and type(self.collector_available) is not bool:
            raise ValueError("collector_available_invalid")
        # Honesty: unavailable / unknown collectors must not look like healthy empty.
        if status in {"unavailable", "grafana_unavailable", "collector_unavailable"}:
            if self.problems:
                raise ValueError("unavailable_must_not_carry_problems")
        if status == "ok":
            if self.grafana_available is not True:
                raise ValueError("hidden_ok_requires_grafana_available")
            if self.collector_available is not True:
                raise ValueError("hidden_ok_requires_collector_available")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        _forbid_physical(
            authority=self.authority,
            authorizes_physical_execution=self.execution_authorization,
            automatic_write=False,
        )
        if self.schema_version != NETWORK_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")
        if self.feature != "JI-08":
            raise ValueError("hidden_feature_must_be_ji08")


@dataclass(frozen=True)
class DependencySurfaceStatus:
    """Honest readiness for Phase 3 twin / Phase 4 memory dependent slices."""

    surface: str
    readiness: DependencyReadiness
    reason: str
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    schema_version: str = NETWORK_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "surface", _require_nonempty("surface", self.surface, max_len=128))
        if self.readiness not in _DEP:
            raise ValueError("dependency_readiness_invalid")
        object.__setattr__(self, "reason", _require_nonempty("reason", self.reason, max_len=1024))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.authority != "none":
            raise ValueError("network_authority_must_be_none")
        if self.schema_version != NETWORK_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class NetworkIntelligenceSnapshot:
    """Aggregated Phase 5 advisory snapshot — authority always none."""

    topology: TopologyComposeResult
    wan: WanPolicyAdvisory
    drift: tuple[DriftPropertyAdvisory, ...]
    hidden: HiddenProblemSurface
    projected_event_count: int = 0
    dependency_surfaces: tuple[DependencySurfaceStatus, ...] = ()
    authority: Authority = "none"
    execution_authorization: bool = False
    overwrites_multiwan_v10: bool = False
    physical_writes: bool = False
    schema_version: str = NETWORK_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if type(self.projected_event_count) is not int or self.projected_event_count < 0:
            raise ValueError("projected_event_count_invalid")
        if self.overwrites_multiwan_v10 or self.physical_writes:
            raise ValueError("network_snapshot_mutate_forbidden")
        _forbid_physical(
            authority=self.authority,
            authorizes_physical_execution=self.execution_authorization,
            automatic_write=False,
        )
        if self.schema_version != NETWORK_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class WanPathLossResult:
    """WAN path-loss simulation context — simulation_only, never mutates Multi-WAN."""

    wan_path: str
    origin_asset_id: str | None
    affected_asset_ids: tuple[str, ...]
    cascading_depth: int
    risk: str
    readiness: DependencyReadiness
    reason: str = ""
    confidence: str = "unknown"
    evidence_ids: tuple[str, ...] = ()
    observed_path: str = ""
    simulation_only: bool = True
    physical_writes: bool = False
    authority: Authority = "none"
    execution_authorization: bool = False
    observed_at: float = field(default_factory=time.time)
    schema_version: str = NETWORK_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "wan_path", _require_nonempty("wan_path", self.wan_path, max_len=128))
        if self.readiness not in _DEP:
            raise ValueError("dependency_readiness_invalid")
        if self.physical_writes or self.execution_authorization:
            raise ValueError("path_loss_mutate_forbidden")
        if not self.simulation_only:
            raise ValueError("path_loss_must_be_simulation_only")
        if self.authority != "none":
            raise ValueError("network_authority_must_be_none")
        object.__setattr__(self, "evidence_ids", tuple(str(x) for x in self.evidence_ids if str(x).strip()))
        object.__setattr__(self, "observed_path", str(self.observed_path or "").strip())
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if type(self.cascading_depth) is not int or self.cascading_depth < 0:
            raise ValueError("cascading_depth_invalid")
        if self.schema_version != NETWORK_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class CrossDeviceCascadeResult:
    """Cross-device cascade from an origin — advisory blast context only."""

    origin: str
    origin_asset_id: str | None
    affected_asset_ids: tuple[str, ...]
    cascading_depth: int
    risk: str
    readiness: DependencyReadiness
    reason: str = ""
    confidence: str = "unknown"
    evidence_ids: tuple[str, ...] = ()
    observed_path: str = ""
    simulation_only: bool = True
    physical_writes: bool = False
    authority: Authority = "none"
    execution_authorization: bool = False
    observed_at: float = field(default_factory=time.time)
    schema_version: str = NETWORK_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "origin", _require_nonempty("origin", self.origin, max_len=128))
        if self.readiness not in _DEP:
            raise ValueError("dependency_readiness_invalid")
        if self.physical_writes or self.execution_authorization or not self.simulation_only:
            raise ValueError("cascade_mutate_forbidden")
        object.__setattr__(self, "evidence_ids", tuple(str(x) for x in self.evidence_ids if str(x).strip()))
        object.__setattr__(self, "observed_path", str(self.observed_path or "").strip())
        if self.authority != "none":
            raise ValueError("network_authority_must_be_none")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if type(self.cascading_depth) is not int or self.cascading_depth < 0:
            raise ValueError("cascading_depth_invalid")
        if self.schema_version != NETWORK_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class HistoricalWanIncidentsResult:
    """Historical WAN incident retrieve — evidence-gated, never fabricated."""

    fingerprint: str
    incidents: tuple[Mapping[str, Any], ...]
    readiness: DependencyReadiness
    reason: str = ""
    invented_data: bool = False
    authority: Authority = "none"
    execution_authorization: bool = False
    observed_at: float = field(default_factory=time.time)
    schema_version: str = NETWORK_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "fingerprint", _require_nonempty("fingerprint", self.fingerprint, max_len=256)
        )
        if self.readiness not in _DEP:
            raise ValueError("dependency_readiness_invalid")
        if self.invented_data:
            raise ValueError("invented_wan_history_forbidden")
        if self.authority != "none" or self.execution_authorization:
            raise ValueError("wan_history_authority_forbidden")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.schema_version != NETWORK_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class DriftRecurrenceResult:
    """Config drift recurrence from memory — evidence-gated."""

    device: str
    property_id: str
    occurrences: tuple[Mapping[str, Any], ...]
    support_count: int
    readiness: DependencyReadiness
    reason: str = ""
    invented_data: bool = False
    authority: Authority = "none"
    execution_authorization: bool = False
    observed_at: float = field(default_factory=time.time)
    schema_version: str = NETWORK_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "device", _require_id("device", self.device))
        object.__setattr__(self, "property_id", _require_id("property_id", self.property_id))
        if self.readiness not in _DEP:
            raise ValueError("dependency_readiness_invalid")
        if type(self.support_count) is not int or self.support_count < 0:
            raise ValueError("support_count_invalid")
        if self.invented_data:
            raise ValueError("invented_drift_recurrence_forbidden")
        if self.authority != "none" or self.execution_authorization:
            raise ValueError("drift_recurrence_authority_forbidden")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.schema_version != NETWORK_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class NetworkDependencyRcaResult:
    """Network dependency-aware RCA hypotheses — advisory only."""

    incident_id: str
    symptom_asset_ids: tuple[str, ...]
    hypotheses: tuple[Mapping[str, Any], ...]
    readiness: DependencyReadiness
    reason: str = ""
    invented_data: bool = False
    authority: Authority = "none"
    execution_authorization: bool = False
    physical_writes: bool = False
    observed_at: float = field(default_factory=time.time)
    schema_version: str = NETWORK_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "incident_id", _require_nonempty("incident_id", self.incident_id, max_len=128)
        )
        if self.readiness not in _DEP:
            raise ValueError("dependency_readiness_invalid")
        if self.invented_data or self.physical_writes or self.execution_authorization:
            raise ValueError("network_rca_mutate_or_invent_forbidden")
        if self.authority != "none":
            raise ValueError("network_authority_must_be_none")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.schema_version != NETWORK_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


def unavailable_integration_statuses(
    now: float | None = None,
    *,
    reason: str = "twin_or_memory_contracts_unavailable",
) -> tuple[DependencySurfaceStatus, ...]:
    """Honest unavailable markers when integration deps are not wired."""
    stamp = _ts(now)
    return tuple(
        DependencySurfaceStatus(
            surface=surface,
            readiness="unavailable",
            reason=reason,
            observed_at=stamp,
        )
        for surface in INTEGRATION_SURFACES
    )


def dependency_blocked_statuses(now: float | None = None) -> tuple[DependencySurfaceStatus, ...]:
    """Back-compat — now emits unavailable (not forever-blocked) honesty markers."""
    return unavailable_integration_statuses(
        now=now,
        reason="integration_deps_not_wired — honest unavailable, no fabricated forecasts",
    )


def new_network_event_id(prefix: str = "netev") -> str:
    return _new_id(prefix)
