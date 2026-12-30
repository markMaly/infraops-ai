"""Dependency-aware root-cause analysis — advisory hypotheses only."""
from __future__ import annotations

from typing import Iterable

from resolver.domain.contracts.twin import TwinConfidence, TwinRcaHypothesis, new_rca_hypothesis
from resolver.domain.twin.graph import TwinDependencyGraph
from resolver.domain.twin.registry import UnifiedAssetRegistry


def dependency_aware_rca(
    graph: TwinDependencyGraph,
    registry: UnifiedAssetRegistry,
    *,
    incident_id: str,
    symptom_asset_ids: Iterable[str],
    unhealthy_asset_ids: Iterable[str] | None = None,
) -> tuple[TwinRcaHypothesis, ...]:
    """Rank shared upstream ancestors of symptomatic assets as RCA hypotheses.

    Prefer unhealthy ancestors. Confidence never claims observed unless a single
    unhealthy ancestor sits on every symptom path.
    """
    symptoms = [str(s) for s in symptom_asset_ids if str(s).strip()]
    if not symptoms:
        return ()

    unhealthy = {str(u) for u in (unhealthy_asset_ids or ())}
    for state in registry.assets():
        if state.health in ("unhealthy", "degraded"):
            unhealthy.add(state.asset.id)

    ancestor_sets = [graph.ancestors(s) for s in symptoms]
    shared = set.intersection(*ancestor_sets) if ancestor_sets else set()
    # Exclude pure leaves that are only the symptom itself when looking upstream.
    shared_upstream = {a for a in shared if any(a != s for s in symptoms)}

    ranked: list[tuple[int, str, TwinConfidence, tuple[str, ...]]] = []
    for candidate in shared_upstream:
        # Score: unhealthy boost + fan-out of descendants among symptoms.
        fanout = sum(1 for s in symptoms if candidate in graph.ancestors(s))
        score = fanout * 10 + (50 if candidate in unhealthy else 0)
        path = tuple(sorted(graph.descendants(candidate) & set(symptoms)))
        if candidate in unhealthy and fanout == len(symptoms):
            conf: TwinConfidence = "observed"
        elif candidate in unhealthy:
            conf = "inferred"
        else:
            conf = "inferred" if fanout == len(symptoms) else "unknown"
        ranked.append((score, candidate, conf, path))

    ranked.sort(key=lambda row: (-row[0], row[1]))
    hypotheses: list[TwinRcaHypothesis] = []
    for score, asset_id, conf, path in ranked[:20]:
        state = registry.get(asset_id)
        name = state.asset.name if state else asset_id
        health = state.health if state else "unknown"
        hypotheses.append(
            new_rca_hypothesis(
                incident_id=incident_id,
                root_asset_id=asset_id,
                hypothesis=f"Shared upstream dependency {name} (health={health}) may explain correlated symptoms.",
                confidence=conf,
                evidence_ids=tuple(symptoms),
                path_asset_ids=path,
            )
        )

    # If no shared upstream, hypothesize each symptom as independent (unknown).
    if not hypotheses:
        for sid in symptoms:
            state = registry.get(sid)
            name = state.asset.name if state else sid
            hypotheses.append(
                new_rca_hypothesis(
                    incident_id=incident_id,
                    root_asset_id=sid,
                    hypothesis=f"No shared upstream for {name}; local or unknown root cause.",
                    confidence="unknown",
                    evidence_ids=(sid,),
                    path_asset_ids=(sid,),
                )
            )
    return tuple(hypotheses)
