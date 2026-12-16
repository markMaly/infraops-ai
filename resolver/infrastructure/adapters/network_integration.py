"""INT-002 — Network Intelligence ↔ Twin / Memory adapters.

Evidence-based: when twin graph / memory facts contracts are satisfied, compute
WAN path-loss, cross-device cascade, historical WAN incidents, drift recurrence,
and network dependency-aware RCA. When deps or evidence are missing → honest
unavailable (never fabricate; never mutate Multi-WAN / physical paths).

Does not import Phase 3/4 packages — uses structural Protocols so #31/#30 can
wire without owning those modules from this PR.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, MutableMapping, Sequence

from resolver.application.ports.network_intelligence import (
    NetworkMemoryFactsPort,
    TwinCascadeGraphPort,
)
from resolver.domain.contracts.network_intelligence import (
    CrossDeviceCascadeResult,
    DependencySurfaceStatus,
    DriftRecurrenceResult,
    HistoricalWanIncidentsResult,
    NetworkDependencyRcaResult,
    WanPathLossResult,
)


def _stamp(now: float | None) -> float:
    return time.time() if now is None else float(now)


def _risk_for(affected_count: int, depth: int, *, known: bool) -> str:
    if not known:
        return "unknown"
    if depth >= 3 or affected_count >= 8:
        return "critical"
    if depth >= 1 or affected_count > 1:
        return "elevated"
    return "limited"


@dataclass
class SimpleNetworkTwinGraph:
    """Hermetic / wiring twin graph — structural TwinCascadeGraphPort.

    Edges are parent→child impact (parent failure cascades to children).
    """

    nodes: set[str] = field(default_factory=set)
    forward: dict[str, set[str]] = field(default_factory=dict)
    reverse: dict[str, set[str]] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)

    def add_node(self, asset_id: str, *, aliases: Iterable[str] | None = None) -> None:
        aid = str(asset_id).strip()
        if not aid:
            raise ValueError("asset_id_required")
        self.nodes.add(aid)
        self.aliases[aid.lower()] = aid
        for alias in aliases or ():
            key = str(alias).strip()
            if key:
                self.aliases[key.lower()] = aid

    def add_edge(self, parent: str, child: str) -> None:
        p = self.resolve_asset(parent) or str(parent).strip()
        c = self.resolve_asset(child) or str(child).strip()
        if not p or not c:
            raise ValueError("edge_endpoints_required")
        if p == c:
            raise ValueError("dependency_self_loop")
        self.nodes.add(p)
        self.nodes.add(c)
        self.aliases.setdefault(p.lower(), p)
        self.aliases.setdefault(c.lower(), c)
        self.forward.setdefault(p, set()).add(c)
        self.reverse.setdefault(c, set()).add(p)

    def resolve_asset(self, token: str) -> str | None:
        key = str(token or "").strip()
        if not key:
            return None
        if key in self.nodes:
            return key
        return self.aliases.get(key.lower())

    def has_node(self, asset_id: str) -> bool:
        return str(asset_id) in self.nodes

    def descendants(self, root: str) -> set[str]:
        resolved = self.resolve_asset(root) or root
        affected: set[str] = set()
        todo = [resolved]
        while todo:
            node = todo.pop()
            if node in affected:
                continue
            affected.add(node)
            todo.extend(self.forward.get(node, ()))
        return affected

    def ancestors(self, leaf: str) -> set[str]:
        resolved = self.resolve_asset(leaf) or leaf
        seen: set[str] = set()
        todo = [resolved]
        while todo:
            node = todo.pop()
            if node in seen:
                continue
            seen.add(node)
            todo.extend(self.reverse.get(node, ()))
        return seen

    def cascading_depth(self, root: str) -> int:
        resolved = self.resolve_asset(root) or root
        depth = {resolved: 0}
        todo = [resolved]
        max_d = 0
        while todo:
            node = todo.pop()
            for child in self.forward.get(node, ()):
                nd = depth[node] + 1
                if child not in depth or nd > depth[child]:
                    depth[child] = nd
                    max_d = max(max_d, nd)
                    todo.append(child)
        return max_d

    def node_ids(self) -> set[str]:
        return set(self.nodes)


@dataclass
class InMemoryNetworkMemoryFacts:
    """Hermetic memory facts store satisfying NetworkMemoryFactsPort."""

    incidents_by_fp: MutableMapping[str, list[Mapping[str, Any]]] = field(default_factory=dict)
    correlations_by_key: MutableMapping[str, list[Mapping[str, Any]]] = field(default_factory=dict)
    rca_by_incident: MutableMapping[str, list[Mapping[str, Any]]] = field(default_factory=dict)
    drift_by_key: MutableMapping[str, list[Mapping[str, Any]]] = field(default_factory=dict)

    def list_incidents_by_fingerprint(
        self, fingerprint: str, *, limit: int = 20
    ) -> Sequence[Mapping[str, Any]]:
        rows = self.incidents_by_fp.get(str(fingerprint), [])
        return tuple(rows[: max(1, int(limit))])

    def list_correlations(
        self, key: str, *, limit: int = 50
    ) -> Sequence[Mapping[str, Any]]:
        rows = self.correlations_by_key.get(str(key), [])
        return tuple(rows[: max(1, int(limit))])

    def list_rca(
        self, incident_id: str, *, limit: int = 20
    ) -> Sequence[Mapping[str, Any]]:
        rows = self.rca_by_incident.get(str(incident_id), [])
        return tuple(rows[: max(1, int(limit))])

    def list_drift_occurrences(
        self, *, device: str, property_id: str, limit: int = 50
    ) -> Sequence[Mapping[str, Any]]:
        key = f"{device}:{property_id}"
        rows = self.drift_by_key.get(key, [])
        return tuple(rows[: max(1, int(limit))])


class UnavailableTwinNetworkAdapter:
    """Default twin adapter — honest unavailable when contracts not wired."""

    def path_loss_context(
        self, *, wan_path: str, now: float | None = None
    ) -> WanPathLossResult:
        return WanPathLossResult(
            wan_path=wan_path,
            origin_asset_id=None,
            affected_asset_ids=(),
            cascading_depth=0,
            risk="unknown",
            readiness="unavailable",
            reason="twin_graph_contract_unavailable",
            confidence="unknown",
            observed_at=_stamp(now),
        )

    def cascade_wan_context(
        self, *, origin: str, now: float | None = None
    ) -> CrossDeviceCascadeResult:
        return CrossDeviceCascadeResult(
            origin=origin,
            origin_asset_id=None,
            affected_asset_ids=(),
            cascading_depth=0,
            risk="unknown",
            readiness="unavailable",
            reason="twin_graph_contract_unavailable",
            confidence="unknown",
            observed_at=_stamp(now),
        )

    def network_dependency_rca(
        self,
        *,
        incident_id: str,
        symptom_asset_ids: Sequence[str],
        unhealthy_asset_ids: Sequence[str] | None = None,
        now: float | None = None,
    ) -> NetworkDependencyRcaResult:
        return NetworkDependencyRcaResult(
            incident_id=incident_id,
            symptom_asset_ids=tuple(str(s) for s in symptom_asset_ids if str(s).strip()),
            hypotheses=(),
            readiness="unavailable",
            reason="twin_graph_contract_unavailable",
            observed_at=_stamp(now),
        )

    def surface_status(self, *, now: float | None = None) -> tuple[DependencySurfaceStatus, ...]:
        stamp = _stamp(now)
        return (
            DependencySurfaceStatus(
                surface="twin_path_loss_sim",
                readiness="unavailable",
                reason="twin_graph_contract_unavailable",
                observed_at=stamp,
            ),
            DependencySurfaceStatus(
                surface="twin_cascade_wan_context",
                readiness="unavailable",
                reason="twin_graph_contract_unavailable",
                observed_at=stamp,
            ),
            DependencySurfaceStatus(
                surface="network_dependency_rca",
                readiness="unavailable",
                reason="twin_graph_contract_unavailable",
                observed_at=stamp,
            ),
        )


class UnavailableMemoryNetworkAdapter:
    """Default memory adapter — honest unavailable when contracts not wired."""

    def drift_recurrence(
        self, *, device: str, property_id: str, now: float | None = None
    ) -> DriftRecurrenceResult:
        return DriftRecurrenceResult(
            device=device,
            property_id=property_id,
            occurrences=(),
            support_count=0,
            readiness="unavailable",
            reason="memory_facts_contract_unavailable",
            observed_at=_stamp(now),
        )

    def wan_incident_history(
        self, *, fingerprint: str, now: float | None = None
    ) -> HistoricalWanIncidentsResult:
        return HistoricalWanIncidentsResult(
            fingerprint=fingerprint,
            incidents=(),
            readiness="unavailable",
            reason="memory_facts_contract_unavailable",
            observed_at=_stamp(now),
        )

    def surface_status(self, *, now: float | None = None) -> tuple[DependencySurfaceStatus, ...]:
        stamp = _stamp(now)
        return (
            DependencySurfaceStatus(
                surface="memory_drift_recurrence",
                readiness="unavailable",
                reason="memory_facts_contract_unavailable",
                observed_at=stamp,
            ),
            DependencySurfaceStatus(
                surface="memory_wan_incident_retrieve",
                readiness="unavailable",
                reason="memory_facts_contract_unavailable",
                observed_at=stamp,
            ),
        )


class EvidenceTwinNetworkAdapter:
    """Real twin-backed network adapter when TwinCascadeGraphPort is satisfied."""

    def __init__(self, graph: TwinCascadeGraphPort):
        self._graph = graph

    def path_loss_context(
        self, *, wan_path: str, now: float | None = None
    ) -> WanPathLossResult:
        stamp = _stamp(now)
        origin = self._graph.resolve_asset(wan_path)
        if origin is None or not self._graph.has_node(origin):
            return WanPathLossResult(
                wan_path=wan_path,
                origin_asset_id=None,
                affected_asset_ids=(),
                cascading_depth=0,
                risk="unknown",
                readiness="unavailable",
                reason="wan_path_not_in_twin_graph",
                confidence="unknown",
                observed_at=stamp,
            )
        affected = tuple(sorted(self._graph.descendants(origin)))
        depth = self._graph.cascading_depth(origin)
        risk = _risk_for(len(affected), depth, known=True)
        readiness = "ready" if len(affected) > 1 or depth > 0 else "partial"
        return WanPathLossResult(
            wan_path=wan_path,
            origin_asset_id=origin,
            affected_asset_ids=affected,
            cascading_depth=depth,
            risk=risk,
            readiness=readiness,  # type: ignore[arg-type]
            reason="",
            confidence="inferred" if readiness == "ready" else "observed",
            observed_at=stamp,
        )

    def cascade_wan_context(
        self, *, origin: str, now: float | None = None
    ) -> CrossDeviceCascadeResult:
        stamp = _stamp(now)
        asset = self._graph.resolve_asset(origin)
        if asset is None or not self._graph.has_node(asset):
            return CrossDeviceCascadeResult(
                origin=origin,
                origin_asset_id=None,
                affected_asset_ids=(),
                cascading_depth=0,
                risk="unknown",
                readiness="unavailable",
                reason="origin_not_in_twin_graph",
                confidence="unknown",
                observed_at=stamp,
            )
        affected = tuple(sorted(self._graph.descendants(asset)))
        depth = self._graph.cascading_depth(asset)
        risk = _risk_for(len(affected), depth, known=True)
        readiness = "ready" if len(affected) > 1 else "partial"
        return CrossDeviceCascadeResult(
            origin=origin,
            origin_asset_id=asset,
            affected_asset_ids=affected,
            cascading_depth=depth,
            risk=risk,
            readiness=readiness,  # type: ignore[arg-type]
            reason="",
            confidence="inferred",
            observed_at=stamp,
        )

    def network_dependency_rca(
        self,
        *,
        incident_id: str,
        symptom_asset_ids: Sequence[str],
        unhealthy_asset_ids: Sequence[str] | None = None,
        now: float | None = None,
    ) -> NetworkDependencyRcaResult:
        stamp = _stamp(now)
        symptoms: list[str] = []
        for raw in symptom_asset_ids:
            resolved = self._graph.resolve_asset(str(raw)) or str(raw).strip()
            if resolved and self._graph.has_node(resolved):
                symptoms.append(resolved)
        if not symptoms:
            return NetworkDependencyRcaResult(
                incident_id=incident_id,
                symptom_asset_ids=(),
                hypotheses=(),
                readiness="unavailable",
                reason="symptoms_not_in_twin_graph",
                observed_at=stamp,
            )

        unhealthy = {
            self._graph.resolve_asset(str(u)) or str(u)
            for u in (unhealthy_asset_ids or ())
            if str(u).strip()
        }
        ancestor_sets = [self._graph.ancestors(s) for s in symptoms]
        shared = set.intersection(*ancestor_sets) if ancestor_sets else set()
        shared_upstream = {a for a in shared if a not in symptoms}

        ranked: list[tuple[int, str]] = []
        for candidate in shared_upstream:
            fanout = sum(1 for s in symptoms if candidate in self._graph.ancestors(s))
            score = fanout * 10 + (50 if candidate in unhealthy else 0)
            ranked.append((score, candidate))
        ranked.sort(key=lambda row: (-row[0], row[1]))

        hypotheses: list[Mapping[str, Any]] = []
        for score, asset_id in ranked[:20]:
            path = tuple(sorted(self._graph.descendants(asset_id) & set(symptoms)))
            conf = (
                "observed"
                if asset_id in unhealthy and score >= 10 * len(symptoms)
                else "inferred"
            )
            hypotheses.append(
                {
                    "root_asset_id": asset_id,
                    "hypothesis": (
                        f"Shared upstream dependency {asset_id} may explain "
                        f"correlated network symptoms."
                    ),
                    "confidence": conf,
                    "path_asset_ids": list(path),
                    "evidence_ids": list(symptoms),
                    "authority": "none",
                    "score": score,
                }
            )
        if not hypotheses:
            for sid in symptoms:
                hypotheses.append(
                    {
                        "root_asset_id": sid,
                        "hypothesis": f"No shared upstream for {sid}; local or unknown root cause.",
                        "confidence": "unknown",
                        "path_asset_ids": [sid],
                        "evidence_ids": [sid],
                        "authority": "none",
                        "score": 0,
                    }
                )

        readiness = "ready" if shared_upstream else "partial"
        return NetworkDependencyRcaResult(
            incident_id=incident_id,
            symptom_asset_ids=tuple(symptoms),
            hypotheses=tuple(hypotheses),
            readiness=readiness,  # type: ignore[arg-type]
            reason="",
            observed_at=stamp,
        )

    def surface_status(self, *, now: float | None = None) -> tuple[DependencySurfaceStatus, ...]:
        stamp = _stamp(now)
        empty = not self._graph.node_ids()
        readiness = "unavailable" if empty else "ready"
        reason = "twin_graph_empty" if empty else "twin_graph_contract_satisfied"
        return (
            DependencySurfaceStatus(
                surface="twin_path_loss_sim",
                readiness=readiness,  # type: ignore[arg-type]
                reason=reason,
                observed_at=stamp,
            ),
            DependencySurfaceStatus(
                surface="twin_cascade_wan_context",
                readiness=readiness,  # type: ignore[arg-type]
                reason=reason,
                observed_at=stamp,
            ),
            DependencySurfaceStatus(
                surface="network_dependency_rca",
                readiness=readiness,  # type: ignore[arg-type]
                reason=reason,
                observed_at=stamp,
            ),
        )


class EvidenceMemoryNetworkAdapter:
    """Real memory-backed network adapter when NetworkMemoryFactsPort is satisfied."""

    def __init__(self, facts: NetworkMemoryFactsPort):
        self._facts = facts

    def drift_recurrence(
        self, *, device: str, property_id: str, now: float | None = None
    ) -> DriftRecurrenceResult:
        stamp = _stamp(now)
        rows = list(self._facts.list_drift_occurrences(device=device, property_id=property_id))
        # Also pull correlations keyed by device:property as supporting evidence.
        corr = list(self._facts.list_correlations(f"{device}:{property_id}"))
        support = len(rows) + len(corr)
        if support == 0:
            return DriftRecurrenceResult(
                device=device,
                property_id=property_id,
                occurrences=(),
                support_count=0,
                readiness="unavailable",
                reason="no_drift_recurrence_evidence",
                observed_at=stamp,
            )
        occurrences = tuple(dict(r) for r in rows) + tuple(
            {"source": "correlation", **dict(c)} for c in corr
        )
        return DriftRecurrenceResult(
            device=device,
            property_id=property_id,
            occurrences=occurrences,
            support_count=support,
            readiness="ready" if len(rows) >= 1 else "partial",
            reason="",
            observed_at=stamp,
        )

    def wan_incident_history(
        self, *, fingerprint: str, now: float | None = None
    ) -> HistoricalWanIncidentsResult:
        stamp = _stamp(now)
        incidents = [dict(r) for r in self._facts.list_incidents_by_fingerprint(fingerprint)]
        if not incidents:
            return HistoricalWanIncidentsResult(
                fingerprint=fingerprint,
                incidents=(),
                readiness="unavailable",
                reason="no_wan_incident_memory",
                observed_at=stamp,
            )
        # Attach RCA rows when present — still advisory.
        enriched: list[Mapping[str, Any]] = []
        for inc in incidents:
            item = dict(inc)
            iid = str(item.get("incident_id") or item.get("id") or "")
            if iid:
                rca = [dict(r) for r in self._facts.list_rca(iid)]
                if rca:
                    item["rca"] = rca
            enriched.append(item)
        return HistoricalWanIncidentsResult(
            fingerprint=fingerprint,
            incidents=tuple(enriched),
            readiness="ready",
            reason="",
            observed_at=stamp,
        )

    def surface_status(self, *, now: float | None = None) -> tuple[DependencySurfaceStatus, ...]:
        stamp = _stamp(now)
        return (
            DependencySurfaceStatus(
                surface="memory_drift_recurrence",
                readiness="ready",
                reason="memory_facts_contract_satisfied",
                observed_at=stamp,
            ),
            DependencySurfaceStatus(
                surface="memory_wan_incident_retrieve",
                readiness="ready",
                reason="memory_facts_contract_satisfied",
                observed_at=stamp,
            ),
        )
