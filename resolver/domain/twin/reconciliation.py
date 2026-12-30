"""State reconciliation — pure projection of observations into registry."""
from __future__ import annotations

from typing import Iterable, Mapping

from resolver.domain.contracts.twin import (
    ReconciliationReport,
    TwinConfidence,
    TwinLink,
    TwinObservation,
    confidence_from_age,
    new_topology_change,
    new_twin_link,
)
from resolver.domain.twin.registry import UnifiedAssetRegistry


def mark_stale_assets(
    registry: UnifiedAssetRegistry,
    *,
    now: float,
    stale_after: float = 3600.0,
) -> tuple[str, ...]:
    """Mark assets older than stale_after as stale/unknown. Returns asset ids marked."""
    marked: list[str] = []
    for state in list(registry.assets()):
        conf = confidence_from_age(
            state.last_observed_at,
            now=now,
            fresh_seconds=min(300.0, stale_after / 2),
            stale_seconds=stale_after,
            base=state.confidence if state.confidence != "unknown" else "observed",
        )
        if conf in ("stale", "unknown") and state.confidence != conf:
            health = "stale" if conf == "stale" else "unknown"
            registry.upsert_asset(
                type(state)(
                    asset=state.asset,
                    adapter_id=state.adapter_id,
                    health=health,  # type: ignore[arg-type]
                    confidence=conf,
                    last_observed_at=state.last_observed_at,
                    plane_roles=state.plane_roles,
                    config_fingerprint=state.config_fingerprint,
                    drift_detected=state.drift_detected,
                    attributes=state.attributes,
                )
            )
            marked.append(state.asset.id)
    return tuple(marked)


def reconcile_observations(
    registry: UnifiedAssetRegistry,
    observations: Iterable[TwinObservation],
    links: Iterable[TwinLink] | None = None,
    *,
    now: float,
    high_water_sequence: int = 0,
    previous_fingerprints: Mapping[str, str] | None = None,
) -> ReconciliationReport:
    """Apply observations and optional links; emit topology change events on drift."""
    applied = 0
    assets_upserted = 0
    links_upserted = 0
    changes = []
    fingerprints = dict(previous_fingerprints or {})

    for obs in observations:
        applied += 1
        state = registry.get(obs.asset_id)
        if state is None:
            continue
        conf: TwinConfidence = obs.confidence
        if obs.observed_at is None and conf in ("observed", "inferred"):
            conf = "unknown"
        elif conf == "observed":
            conf = confidence_from_age(obs.observed_at, now=now, base="observed")
        health = state.health
        value = dict(obs.value or {})
        status = value.get("status") or value.get("health")
        if isinstance(status, str) and status.lower() in ("healthy", "ok", "up"):
            health = "healthy" if conf == "observed" else state.health
        elif isinstance(status, str) and status.lower() in ("degraded", "warn", "warning"):
            health = "degraded"
        elif isinstance(status, str) and status.lower() in ("unhealthy", "down", "critical", "error"):
            health = "unhealthy"
        elif conf in ("stale", "unknown"):
            health = "stale" if conf == "stale" else "unknown"

        fp = value.get("config_fingerprint")
        drift = state.drift_detected
        if isinstance(fp, str) and fp:
            prev = fingerprints.get(obs.asset_id) or state.config_fingerprint
            if prev and prev != fp:
                drift = True
                changes.append(
                    new_topology_change(
                        change_type="config_drift",
                        asset_id=obs.asset_id,
                        confidence="observed",
                        observed_at=obs.observed_at,
                        before={"config_fingerprint": prev},
                        after={"config_fingerprint": fp},
                    )
                )
            fingerprints[obs.asset_id] = fp

        registry.record_observation(obs)
        registry.upsert_asset(
            type(state)(
                asset=state.asset,
                adapter_id=state.adapter_id,
                health=health,  # type: ignore[arg-type]
                confidence=conf,
                last_observed_at=obs.observed_at,
                plane_roles=state.plane_roles,
                config_fingerprint=fp if isinstance(fp, str) else state.config_fingerprint,
                drift_detected=drift,
                attributes={**dict(state.attributes), **{k: v for k, v in value.items() if k != "status"}},
            )
        )
        assets_upserted += 1

    for link in links or ():
        try:
            registry.upsert_link(link)
            links_upserted += 1
            changes.append(
                new_topology_change(
                    change_type="link_upsert",
                    asset_id=link.source_asset_id,
                    confidence=link.confidence,
                    observed_at=link.observed_at,
                    after={
                        "target": link.target_asset_id,
                        "plane": link.plane,
                        "relation": link.relation,
                    },
                )
            )
        except ValueError:
            # Missing endpoints — skip rather than invent.
            continue

    stale = mark_stale_assets(registry, now=now)
    for asset_id in stale:
        changes.append(
            new_topology_change(
                change_type="marked_stale",
                asset_id=asset_id,
                confidence="stale",
                observed_at=now,
            )
        )

    return ReconciliationReport(
        applied_events=applied,
        assets_upserted=assets_upserted,
        links_upserted=links_upserted,
        stale_marked=len(stale),
        changes=tuple(changes),
        high_water_sequence=high_water_sequence,
    )


def physical_link_from_neighbor(
    *,
    source_asset_id: str,
    target_asset_id: str,
    protocol: str,
    confidence: TwinConfidence,
    observed_at: float | None,
    now: float | None = None,
) -> TwinLink:
    """Build a physical-plane link. Never sets physical_attachment_verified=True from inference.

    DT-H3: age-downgrade confidence from ``observed_at`` relative to ``now``.
    """
    base: TwinConfidence = (
        confidence if confidence in ("observed", "inferred", "stale", "unknown") else "unknown"
    )
    # Never upgrade unknown via age; only downgrade observed/inferred → stale/unknown.
    conf: TwinConfidence = (
        "unknown" if base == "unknown" else confidence_from_age(observed_at, now=now, base=base)
    )
    return new_twin_link(
        source_asset_id=source_asset_id,
        target_asset_id=target_asset_id,
        plane="physical",
        relation="neighbor",
        confidence=conf,
        observed_at=observed_at,
        physical_attachment_verified=False,
        attributes={"protocol": protocol},
    )
