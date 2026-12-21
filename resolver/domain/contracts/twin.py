"""JARVIS 3.0 Phase 3 — Digital Twin domain contracts.

Extends P2-A catalog types (Asset / DependencyEdge / TelemetryObservation).
Does not duplicate asset models. Twin outputs are advisory: authority stays
``none`` and physical writes are never authorized from twin paths.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping

from .catalog import SCHEMA_VERSION, Asset, DependencyEdge, DomainFailure, Lifecycle

# Observation confidence — required distinction for twin honesty.
TwinConfidence = Literal["observed", "inferred", "stale", "unknown"]
TopologyPlane = Literal["physical", "logical"]
HealthStatus = Literal["healthy", "degraded", "unhealthy", "unknown", "stale"]
TwinAuthority = Literal["none"]  # twin never elevates

TWIN_SCHEMA_VERSION = "jarvis-twin-v1"

ADAPTER_FLEET: tuple[str, ...] = (
    "mikrotik_ccr2004",
    "mikrotik_crs310",
    "mikrotik_crs328",
    "zyxel_nwa210ax",
    "starlink",
    "teltonika_5g",
    "qnap_ts673a",
    "ubuntu_nuc",
    "technitium_dns",
    "cloudflare_tunnel",
    "grafana",
    "prometheus",
    "loki",
    "fibaro_hc3",
    "plex",
    "docker",
)

# Fleet adapter metadata — shared by application + infrastructure (no layer leak).
FLEET_ADAPTER_MAP: dict[str, dict[str, str]] = {
    "mikrotik_ccr2004": {"kind": "routing", "runtime": "ccr2004", "catalog": "mikrotik_ccr2004"},
    "mikrotik_crs310": {"kind": "switching", "runtime": "crs310", "catalog": "mikrotik_crs310"},
    "mikrotik_crs328": {"kind": "switching", "runtime": "crs328", "catalog": "mikrotik_crs328"},
    "zyxel_nwa210ax": {"kind": "wifi", "runtime": "zyxel", "catalog": "zyxel_nwa210ax"},
    "starlink": {"kind": "wan", "runtime": "starlink", "catalog": "starlink_wan"},
    "teltonika_5g": {"kind": "wan", "runtime": "teltonika", "catalog": "teltonika_5g"},
    "qnap_ts673a": {"kind": "storage", "runtime": "qnap", "catalog": "qnap_nas"},
    "ubuntu_nuc": {"kind": "compute", "runtime": "ubuntu_nuc", "catalog": "ubuntu_nuc"},
    "technitium_dns": {"kind": "dns", "runtime": "technitium", "catalog": "technitium_dns1"},
    "cloudflare_tunnel": {"kind": "edge", "runtime": "cloudflare_tunnel", "catalog": "cloudflare_tunnel"},
    "grafana": {"kind": "observability", "runtime": "grafana", "catalog": "grafana"},
    "prometheus": {"kind": "observability", "runtime": "prometheus", "catalog": "prometheus"},
    "loki": {"kind": "observability", "runtime": "loki", "catalog": "prometheus"},
    "fibaro_hc3": {"kind": "smarthome", "runtime": "fibaro", "catalog": "fibaro_hc3"},
    "plex": {"kind": "media", "runtime": "plex", "catalog": "plex"},
    "docker": {"kind": "runtime", "runtime": "docker", "catalog": "docker"},
}


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _require_nonempty(name: str, value: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{name}_required")
    if len(text) > 256:
        raise ValueError(f"{name}_too_long")
    return text


def _require_confidence(value: str) -> TwinConfidence:
    if value not in ("observed", "inferred", "stale", "unknown"):
        raise ValueError("twin_confidence_invalid")
    return value  # type: ignore[return-value]


def _require_plane(value: str) -> TopologyPlane:
    if value not in ("physical", "logical"):
        raise ValueError("topology_plane_invalid")
    return value  # type: ignore[return-value]


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:
        raise ValueError("timestamp_invalid")
    return stamp


def _optional_ts(value: float | None) -> float | None:
    """Keep missing timestamps missing. Never fabricate ingest/now as evidence."""
    if value is None:
        return None
    return _ts(value)


@dataclass(frozen=True)
class TwinObservation:
    """Single observation with explicit confidence class."""

    id: str
    asset_id: str
    kind: str
    confidence: TwinConfidence
    observed_at: float | None = None
    value: Mapping[str, Any] = field(default_factory=dict)
    source: str = "unknown"
    schema_version: str = TWIN_SCHEMA_VERSION
    failure: DomainFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "asset_id", _require_nonempty("asset_id", self.asset_id))
        object.__setattr__(self, "kind", _require_nonempty("kind", self.kind))
        object.__setattr__(self, "confidence", _require_confidence(self.confidence))
        object.__setattr__(self, "observed_at", _optional_ts(self.observed_at))
        object.__setattr__(self, "source", _require_nonempty("source", self.source))
        if self.schema_version != TWIN_SCHEMA_VERSION:
            raise ValueError("twin_schema_version_mismatch")


@dataclass(frozen=True)
class TwinLink:
    """Physical or logical link; inferred links must not claim physical confirmation."""

    id: str
    source_asset_id: str
    target_asset_id: str
    plane: TopologyPlane
    relation: str
    confidence: TwinConfidence
    observed_at: float | None = None
    physical_attachment_verified: bool = False
    schema_version: str = TWIN_SCHEMA_VERSION
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(
            self, "source_asset_id", _require_nonempty("source_asset_id", self.source_asset_id)
        )
        object.__setattr__(
            self, "target_asset_id", _require_nonempty("target_asset_id", self.target_asset_id)
        )
        if self.source_asset_id == self.target_asset_id:
            raise ValueError("twin_link_self_loop")
        object.__setattr__(self, "plane", _require_plane(self.plane))
        object.__setattr__(self, "relation", _require_nonempty("relation", self.relation))
        object.__setattr__(self, "confidence", _require_confidence(self.confidence))
        object.__setattr__(self, "observed_at", _optional_ts(self.observed_at))
        if self.physical_attachment_verified and self.confidence != "observed":
            raise ValueError("physical_verified_requires_observed")
        if self.physical_attachment_verified and self.plane != "physical":
            raise ValueError("physical_verified_requires_physical_plane")


@dataclass(frozen=True)
class FailureMode:
    """Catalogued failure mode for blast-radius / RCA simulation."""

    id: str
    asset_kind: str
    mode: str
    severity: str = "unknown"
    description: str = ""
    schema_version: str = TWIN_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "asset_kind", _require_nonempty("asset_kind", self.asset_kind))
        object.__setattr__(self, "mode", _require_nonempty("mode", self.mode))


@dataclass(frozen=True)
class TwinAssetState:
    """Live twin projection of one asset — wraps catalog Asset + health."""

    asset: Asset
    adapter_id: str | None
    health: HealthStatus
    confidence: TwinConfidence
    last_observed_at: float | None
    plane_roles: tuple[TopologyPlane, ...] = ()
    config_fingerprint: str | None = None
    drift_detected: bool = False
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "confidence", _require_confidence(self.confidence))
        if self.health not in ("healthy", "degraded", "unhealthy", "unknown", "stale"):
            raise ValueError("health_status_invalid")
        if self.last_observed_at is not None:
            object.__setattr__(self, "last_observed_at", _ts(self.last_observed_at))


@dataclass(frozen=True)
class BlastRadiusResult:
    """Advisory blast radius — never grants admission or physical writes."""

    target_asset_id: str
    scope: str
    affected_asset_ids: tuple[str, ...]
    critical_affected: tuple[str, ...]
    cascading_depth: int
    risk: str
    confidence: TwinConfidence
    authority: TwinAuthority = "none"
    physical_writes: bool = False
    simulation_only: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "target_asset_id", _require_nonempty("target_asset_id", self.target_asset_id)
        )
        if self.authority != "none":
            raise ValueError("twin_authority_must_be_none")
        if self.physical_writes:
            raise ValueError("twin_physical_writes_forbidden")
        if not self.simulation_only:
            raise ValueError("twin_must_be_simulation_only")
        object.__setattr__(self, "confidence", _require_confidence(self.confidence))


@dataclass(frozen=True)
class IncidentImpactResult:
    """Maps an incident onto twin topology for impact analysis."""

    incident_id: str
    origin_asset_ids: tuple[str, ...]
    impacted_asset_ids: tuple[str, ...]
    blast: BlastRadiusResult
    confidence: TwinConfidence
    authority: TwinAuthority = "none"

    def __post_init__(self) -> None:
        object.__setattr__(self, "incident_id", _require_nonempty("incident_id", self.incident_id))
        if self.authority != "none":
            raise ValueError("twin_authority_must_be_none")
        object.__setattr__(self, "confidence", _require_confidence(self.confidence))


@dataclass(frozen=True)
class TwinRcaHypothesis:
    """Dependency-aware RCA hypothesis — advisory only."""

    id: str
    incident_id: str
    root_asset_id: str
    hypothesis: str
    confidence: TwinConfidence
    evidence_ids: tuple[str, ...] = ()
    path_asset_ids: tuple[str, ...] = ()
    authority: TwinAuthority = "none"

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "incident_id", _require_nonempty("incident_id", self.incident_id))
        object.__setattr__(self, "root_asset_id", _require_nonempty("root_asset_id", self.root_asset_id))
        object.__setattr__(self, "hypothesis", _require_nonempty("hypothesis", self.hypothesis))
        object.__setattr__(self, "confidence", _require_confidence(self.confidence))
        if self.authority != "none":
            raise ValueError("twin_authority_must_be_none")


@dataclass(frozen=True)
class TopologyChangeEvent:
    """Topology change detected during twin reconciliation."""

    id: str
    change_type: str
    asset_id: str
    confidence: TwinConfidence
    observed_at: float | None = None
    before: Mapping[str, Any] = field(default_factory=dict)
    after: Mapping[str, Any] = field(default_factory=dict)
    authority: TwinAuthority = "none"

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "change_type", _require_nonempty("change_type", self.change_type))
        object.__setattr__(self, "asset_id", _require_nonempty("asset_id", self.asset_id))
        object.__setattr__(self, "confidence", _require_confidence(self.confidence))
        # Missing link/event observation time stays missing. Never fabricate wall clock.
        object.__setattr__(self, "observed_at", _optional_ts(self.observed_at))
        if self.authority != "none":
            raise ValueError("twin_authority_must_be_none")


@dataclass(frozen=True)
class ReconciliationReport:
    """Result of projecting events / probes into twin state."""

    applied_events: int
    assets_upserted: int
    links_upserted: int
    stale_marked: int
    changes: tuple[TopologyChangeEvent, ...]
    high_water_sequence: int
    authority: TwinAuthority = "none"
    physical_writes: bool = False

    def __post_init__(self) -> None:
        if self.authority != "none":
            raise ValueError("twin_authority_must_be_none")
        if self.physical_writes:
            raise ValueError("twin_physical_writes_forbidden")
        if self.applied_events < 0 or self.assets_upserted < 0 or self.links_upserted < 0:
            raise ValueError("reconciliation_counts_invalid")


@dataclass(frozen=True)
class TwinGraphSnapshot:
    """Full twin graph projection for API / UI."""

    assets: tuple[TwinAssetState, ...]
    links: tuple[TwinLink, ...]
    dependencies: tuple[DependencyEdge, ...]
    generated_at: float
    as_of: float | None = None
    historical: bool = False
    fidelity_score: float | None = None
    authority: TwinAuthority = "none"
    physical_writes: bool = False
    schema_version: str = TWIN_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "generated_at", _ts(self.generated_at))
        if self.as_of is not None:
            object.__setattr__(self, "as_of", _ts(self.as_of))
        if self.authority != "none":
            raise ValueError("twin_authority_must_be_none")
        if self.physical_writes:
            raise ValueError("twin_physical_writes_forbidden")
        if self.fidelity_score is not None and not (0.0 <= float(self.fidelity_score) <= 1.0):
            raise ValueError("fidelity_score_out_of_range")


def new_twin_observation(**kwargs: Any) -> TwinObservation:
    kwargs.setdefault("id", _new_id("tobs"))
    return TwinObservation(**kwargs)


def new_twin_link(**kwargs: Any) -> TwinLink:
    kwargs.setdefault("id", _new_id("tlink"))
    return TwinLink(**kwargs)


def new_topology_change(**kwargs: Any) -> TopologyChangeEvent:
    kwargs.setdefault("id", _new_id("tchg"))
    return TopologyChangeEvent(**kwargs)


def new_rca_hypothesis(**kwargs: Any) -> TwinRcaHypothesis:
    kwargs.setdefault("id", _new_id("trca"))
    return TwinRcaHypothesis(**kwargs)


def confidence_from_age(
    observed_at: float | None,
    *,
    now: float | None = None,
    fresh_seconds: float = 300.0,
    stale_seconds: float = 3600.0,
    base: TwinConfidence = "observed",
) -> TwinConfidence:
    """Downgrade confidence by age. Missing timestamp → unknown."""
    if observed_at is None:
        return "unknown"
    stamp = _ts(now)
    age = stamp - float(observed_at)
    if age < 0:
        return "unknown"
    if age <= fresh_seconds:
        return base
    if age <= stale_seconds:
        return "stale"
    return "unknown"
