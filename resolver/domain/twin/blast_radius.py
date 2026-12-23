"""Blast radius and incident impact — advisory simulation only."""
from __future__ import annotations

from typing import Iterable, Mapping

from resolver.domain.contracts.twin import (
    BlastRadiusResult,
    IncidentImpactResult,
    TwinConfidence,
)
from resolver.domain.twin.graph import TwinDependencyGraph
from resolver.domain.twin.registry import UnifiedAssetRegistry


def compute_blast_radius(
    graph: TwinDependencyGraph,
    registry: UnifiedAssetRegistry,
    *,
    target_asset_id: str,
    scope: str = "service",
    critical_names: Iterable[str] | None = None,
) -> BlastRadiusResult:
    if scope not in ("service", "connectivity", "configuration"):
        raise ValueError("unknown_operation_scope")
    if not registry.get(target_asset_id) and target_asset_id not in graph.nodes:
        # Unknown target — fail closed with unknown risk, still simulation-only.
        return BlastRadiusResult(
            target_asset_id=target_asset_id,
            scope=scope,
            affected_asset_ids=(target_asset_id,),
            critical_affected=(),
            cascading_depth=0,
            risk="unknown",
            confidence="unknown",
        )

    affected = sorted(graph.descendants(target_asset_id))
    depth = graph.cascading_depth(target_asset_id)

    critical_ids: set[str] = set()
    name_set = {str(n) for n in (critical_names or ())}
    for state in registry.assets():
        if state.asset.name in name_set or (state.adapter_id and state.adapter_id in name_set):
            critical_ids.add(state.asset.id)
        # Also allow direct asset ids in the critical list.
        if state.asset.id in name_set:
            critical_ids.add(state.asset.id)

    critical_hit = tuple(sorted(set(affected) & critical_ids))
    enrolled = target_asset_id in graph.nodes
    target_state = registry.get(target_asset_id)
    twin_conf: TwinConfidence = (
        target_state.confidence if target_state is not None else "unknown"
    )
    # Descendants include the root; real cascade needs at least one other node.
    has_dependents = any(aid != target_asset_id for aid in affected)
    if not enrolled:
        risk = "unknown"
        confidence: TwinConfidence = "unknown"
    elif not has_dependents:
        # BLAST-ENROLLED: self-only enrolled blast must not invent observed when
        # the twin asset is unknown / not independently observed.
        risk = "limited" if enrolled else "unknown"
        confidence = twin_conf if twin_conf in ("observed", "inferred", "stale") else "unknown"
    elif critical_hit:
        risk = "critical"
        confidence = "inferred"
    elif has_dependents:
        risk = "elevated"
        confidence = "inferred"
    else:
        risk = "limited"
        confidence = "unknown"

    return BlastRadiusResult(
        target_asset_id=target_asset_id,
        scope=scope,
        affected_asset_ids=tuple(affected),
        critical_affected=critical_hit,
        cascading_depth=depth,
        risk=risk,
        confidence=confidence,
    )


def incident_impact(
    graph: TwinDependencyGraph,
    registry: UnifiedAssetRegistry,
    *,
    incident_id: str,
    origin_asset_ids: Iterable[str],
    scope: str = "service",
    critical_names: Iterable[str] | None = None,
) -> IncidentImpactResult:
    origins = tuple(sorted({str(a) for a in origin_asset_ids if str(a).strip()}))
    if not origins:
        empty = BlastRadiusResult(
            target_asset_id="unknown",
            scope=scope,
            affected_asset_ids=(),
            critical_affected=(),
            cascading_depth=0,
            risk="unknown",
            confidence="unknown",
        )
        return IncidentImpactResult(
            incident_id=incident_id,
            origin_asset_ids=(),
            impacted_asset_ids=(),
            blast=empty,
            confidence="unknown",
        )

    # Union of blast radii from each origin; report primary origin blast.
    impacted: set[str] = set()
    primary = None
    for origin in origins:
        blast = compute_blast_radius(
            graph, registry, target_asset_id=origin, scope=scope, critical_names=critical_names
        )
        impacted.update(blast.affected_asset_ids)
        if primary is None:
            primary = blast

    assert primary is not None
    # Recompute a composite blast for honesty on cascading depth.
    composite = BlastRadiusResult(
        target_asset_id=origins[0],
        scope=scope,
        affected_asset_ids=tuple(sorted(impacted)),
        critical_affected=tuple(
            sorted(set(primary.critical_affected) | set().union(
                *(
                    set(
                        compute_blast_radius(
                            graph, registry, target_asset_id=o, scope=scope, critical_names=critical_names
                        ).critical_affected
                    )
                    for o in origins[1:]
                )
            ))
        ),
        cascading_depth=max(
            (
                compute_blast_radius(
                    graph, registry, target_asset_id=o, scope=scope, critical_names=critical_names
                ).cascading_depth
                for o in origins
            ),
            default=0,
        ),
        risk=primary.risk
        if len(origins) == 1
        else (
            "critical"
            if any(
                compute_blast_radius(
                    graph, registry, target_asset_id=o, scope=scope, critical_names=critical_names
                ).risk
                == "critical"
                for o in origins
            )
            else "elevated"
        ),
        confidence="inferred" if len(origins) > 1 else primary.confidence,
    )
    return IncidentImpactResult(
        incident_id=incident_id,
        origin_asset_ids=origins,
        impacted_asset_ids=tuple(sorted(impacted)),
        blast=composite,
        confidence=composite.confidence,
    )


def serialize_blast(result: BlastRadiusResult) -> Mapping[str, object]:
    return {
        "target": result.target_asset_id,
        "scope": result.scope,
        "affected": list(result.affected_asset_ids),
        "critical_affected": list(result.critical_affected),
        "cascading_depth": result.cascading_depth,
        "risk": result.risk,
        "confidence": result.confidence,
        "authority": result.authority,
        "physical_writes": result.physical_writes,
        "simulation_only": result.simulation_only,
    }
