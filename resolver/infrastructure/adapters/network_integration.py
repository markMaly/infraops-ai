"""INT-002 — Network Intelligence ↔ Twin / Memory adapters.

Evidence-based: when a Phase 3 ``TwinDependencyGraph`` / Phase 4
``SqliteMemoryStore`` contract is satisfied, compute WAN path-loss, cross-device
cascade, historical WAN incidents, drift recurrence, and network
dependency-aware RCA. When deps or evidence are missing → honest unavailable
(never fabricate; never mutate Multi-WAN / physical paths).

Does not import Phase 3/4 packages — duck-types the real contracts so #31/#30
can wire without owning those modules from this PR. Hermetic fakes live in tests.
"""
from __future__ import annotations

import time
from dataclasses import asdict, is_dataclass
from typing import Any, Mapping, Sequence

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


def record_as_mapping(row: Any) -> dict[str, Any] | None:
    """Convert Memory store rows (mapping or typed record) to a plain dict."""
    if row is None:
        return None
    if isinstance(row, Mapping):
        return dict(row)
    if is_dataclass(row) and not isinstance(row, type):
        try:
            return asdict(row)
        except (TypeError, ValueError):
            pass
    raw = getattr(row, "__dict__", None)
    if isinstance(raw, dict):
        return {k: v for k, v in raw.items() if not str(k).startswith("_")}
    return None


def _asset_id_from_registry_row(row: Any) -> str | None:
    if row is None:
        return None
    asset = getattr(row, "asset", None)
    if asset is not None:
        aid = getattr(asset, "id", None)
        if aid:
            return str(aid)
    if isinstance(row, Mapping):
        nested = row.get("asset")
        if isinstance(nested, Mapping) and nested.get("id"):
            return str(nested["id"])
        if row.get("id"):
            return str(row["id"])
        if row.get("asset_id"):
            return str(row["asset_id"])
    aid = getattr(row, "id", None) or getattr(row, "asset_id", None)
    return str(aid) if aid else None


def twin_graph_contract_satisfied(graph: Any) -> bool:
    if graph is None:
        return False
    nodes = getattr(graph, "nodes", None)
    forward = getattr(graph, "forward", None)
    if nodes is None or forward is None:
        return False
    if not callable(getattr(graph, "descendants", None)):
        return False
    if not callable(getattr(graph, "ancestors", None)):
        return False
    return True


def memory_store_contract_satisfied(store: Any) -> bool:
    if store is None:
        return False
    return all(
        callable(getattr(store, name, None))
        for name in ("list_by_fingerprint", "list_correlations", "list_rca")
    )


class TwinDependencyGraphView:
    """Wrap a real TwinDependencyGraph (+ optional registry) for Network INT-002.

    Cycle-safe: cascading depth uses a bounded walk over ``forward`` and never
    calls an unbounded graph ``cascading_depth`` implementation.
    """

    def __init__(self, graph: Any, registry: Any | None = None) -> None:
        if not twin_graph_contract_satisfied(graph):
            raise ValueError("twin_graph_contract_unsatisfied")
        self._graph = graph
        self._registry = registry

    def node_ids(self) -> set[str]:
        return {str(n) for n in (getattr(self._graph, "nodes", None) or ()) if str(n).strip()}

    def has_node(self, asset_id: str) -> bool:
        return str(asset_id) in self.node_ids()

    def resolve_asset(self, token: str) -> str | None:
        key = str(token or "").strip()
        if not key:
            return None
        nodes = self.node_ids()
        if key in nodes:
            return key
        lowered = {n.lower(): n for n in nodes}
        if key.lower() in lowered:
            return lowered[key.lower()]
        registry = self._registry
        if registry is None:
            return None
        for meth_name in ("get_by_name", "get_by_adapter"):
            meth = getattr(registry, meth_name, None)
            if not callable(meth):
                continue
            aid = _asset_id_from_registry_row(meth(key))
            if aid and aid in nodes:
                return aid
        get = getattr(registry, "get", None)
        if callable(get):
            row = get(key)
            if row is not None:
                aid = _asset_id_from_registry_row(row) or key
                if aid in nodes:
                    return aid
        return None

    def descendants(self, root: str) -> set[str]:
        resolved = self.resolve_asset(root) or str(root)
        try:
            found = self._graph.descendants(resolved)
        except Exception:
            found = set()
        return {str(x) for x in (found or ())}

    def ancestors(self, leaf: str) -> set[str]:
        resolved = self.resolve_asset(leaf) or str(leaf)
        try:
            found = self._graph.ancestors(resolved)
        except Exception:
            found = set()
        return {str(x) for x in (found or ())}

    def _children(self, node: str) -> tuple[str, ...]:
        forward = getattr(self._graph, "forward", {}) or {}
        kids = forward.get(node, ()) if isinstance(forward, Mapping) else ()
        return tuple(str(c) for c in kids)

    def has_cycle(self) -> bool:
        nodes = self.node_ids()
        indegree = {n: 0 for n in nodes}
        forward = getattr(self._graph, "forward", {}) or {}
        if not isinstance(forward, Mapping):
            return True
        for parent, children in forward.items():
            parent_id = str(parent)
            indegree.setdefault(parent_id, indegree.get(parent_id, 0))
            for child in children or ():
                child_id = str(child)
                indegree[child_id] = indegree.get(child_id, 0) + 1
                indegree.setdefault(parent_id, indegree.get(parent_id, 0))
        queue = [n for n, d in indegree.items() if d == 0]
        visited = 0
        steps = 0
        limit = max(1, len(indegree) * (len(indegree) + 2) + 8)
        while queue:
            steps += 1
            if steps > limit:
                return True
            node = queue.pop()
            visited += 1
            children = forward.get(node, ()) if isinstance(forward, Mapping) else ()
            for child in children or ():
                child_id = str(child)
                indegree[child_id] = indegree.get(child_id, 0) - 1
                if indegree[child_id] == 0:
                    queue.append(child_id)
        return visited != len(indegree)

    def edge_count(self) -> int:
        forward = getattr(self._graph, "forward", {}) or {}
        if not isinstance(forward, Mapping):
            return 0
        return sum(len(children or ()) for children in forward.values())

    def cascading_depth(self, root: str) -> int:
        if self.has_cycle():
            raise ValueError("twin_graph_cycle")
        resolved = self.resolve_asset(root) or str(root)
        nodes = self.node_ids()
        depth = {resolved: 0}
        todo = [resolved]
        max_d = 0
        steps = 0
        limit = max(1, len(nodes) * (len(nodes) + 2) + 8)
        while todo:
            steps += 1
            if steps > limit:
                raise ValueError("twin_graph_cycle")
            node = todo.pop()
            for child in self._children(node):
                nd = depth[node] + 1
                if child in depth and nd <= depth[child]:
                    continue
                if child in depth and nd > depth[child]:
                    raise ValueError("twin_graph_cycle")
                depth[child] = nd
                max_d = max(max_d, nd)
                todo.append(child)
        return max_d


class MemoryStoreFactsView:
    """Wrap a real SqliteMemoryStore (or duck-typed equivalent) as facts."""

    def __init__(self, store: Any) -> None:
        if not memory_store_contract_satisfied(store):
            raise ValueError("memory_store_contract_unsatisfied")
        self._store = store

    def list_by_fingerprint(
        self, fingerprint: str, *, limit: int = 20
    ) -> Sequence[Mapping[str, Any]]:
        rows = self._store.list_by_fingerprint(fingerprint, limit=limit)
        return tuple(m for m in (record_as_mapping(r) for r in (rows or ())) if m is not None)

    def list_correlations(
        self, key: str, *, limit: int = 50
    ) -> Sequence[Mapping[str, Any]]:
        rows = self._store.list_correlations(key, limit=limit)
        return tuple(m for m in (record_as_mapping(r) for r in (rows or ())) if m is not None)

    def list_rca(
        self, incident_id: str, *, limit: int = 20
    ) -> Sequence[Mapping[str, Any]]:
        rows = self._store.list_rca(incident_id, limit=limit)
        return tuple(m for m in (record_as_mapping(r) for r in (rows or ())) if m is not None)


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


def _unavailable_path_loss(
    *, wan_path: str, reason: str, now: float | None
) -> WanPathLossResult:
    return WanPathLossResult(
        wan_path=wan_path,
        origin_asset_id=None,
        affected_asset_ids=(),
        cascading_depth=0,
        risk="unknown",
        readiness="unavailable",
        reason=reason,
        confidence="unknown",
        observed_at=_stamp(now),
    )


def _unavailable_cascade(
    *, origin: str, reason: str, now: float | None
) -> CrossDeviceCascadeResult:
    return CrossDeviceCascadeResult(
        origin=origin,
        origin_asset_id=None,
        affected_asset_ids=(),
        cascading_depth=0,
        risk="unknown",
        readiness="unavailable",
        reason=reason,
        confidence="unknown",
        observed_at=_stamp(now),
    )


class EvidenceTwinNetworkAdapter:
    """Twin-backed network adapter when a TwinDependencyGraph contract is satisfied."""

    def __init__(self, graph: Any, *, registry: Any | None = None) -> None:
        if isinstance(graph, TwinDependencyGraphView):
            self._graph = graph
        else:
            self._graph = TwinDependencyGraphView(graph, registry)
        self._query_readiness: dict[str, str] = {}

    def _cycle_blocked(self) -> bool:
        return self._graph.has_cycle()

    def _record_query(self, surface: str, readiness: str) -> None:
        self._query_readiness[surface] = readiness

    def path_loss_context(
        self, *, wan_path: str, now: float | None = None
    ) -> WanPathLossResult:
        stamp = _stamp(now)
        if self._cycle_blocked():
            result = _unavailable_path_loss(
                wan_path=wan_path, reason="twin_graph_cycle", now=stamp
            )
            self._record_query("twin_path_loss_sim", result.readiness)
            return result
        origin = self._graph.resolve_asset(wan_path)
        if origin is None or not self._graph.has_node(origin):
            result = _unavailable_path_loss(
                wan_path=wan_path, reason="wan_path_not_in_twin_graph", now=stamp
            )
            self._record_query("twin_path_loss_sim", result.readiness)
            return result
        try:
            affected = tuple(sorted(self._graph.descendants(origin)))
            depth = self._graph.cascading_depth(origin)
        except ValueError as exc:
            reason = "twin_graph_cycle" if "cycle" in str(exc) else "twin_graph_query_failed"
            result = _unavailable_path_loss(wan_path=wan_path, reason=reason, now=stamp)
            self._record_query("twin_path_loss_sim", result.readiness)
            return result
        risk = _risk_for(len(affected), depth, known=True)
        readiness = "ready" if len(affected) > 1 or depth > 0 else "partial"
        self._record_query("twin_path_loss_sim", readiness)
        return WanPathLossResult(
            wan_path=wan_path,
            origin_asset_id=origin,
            affected_asset_ids=affected,
            cascading_depth=depth,
            risk=risk,
            readiness=readiness,  # type: ignore[arg-type]
            reason="",
            confidence="inferred" if readiness == "ready" else "observed",
            evidence_ids=affected,
            observed_path=origin,
            observed_at=stamp,
        )

    def cascade_wan_context(
        self, *, origin: str, now: float | None = None
    ) -> CrossDeviceCascadeResult:
        stamp = _stamp(now)
        if self._cycle_blocked():
            result = _unavailable_cascade(
                origin=origin, reason="twin_graph_cycle", now=stamp
            )
            self._record_query("twin_cascade_wan_context", result.readiness)
            return result
        asset = self._graph.resolve_asset(origin)
        if asset is None or not self._graph.has_node(asset):
            result = _unavailable_cascade(
                origin=origin, reason="origin_not_in_twin_graph", now=stamp
            )
            self._record_query("twin_cascade_wan_context", result.readiness)
            return result
        try:
            affected = tuple(sorted(self._graph.descendants(asset)))
            depth = self._graph.cascading_depth(asset)
        except ValueError as exc:
            reason = "twin_graph_cycle" if "cycle" in str(exc) else "twin_graph_query_failed"
            result = _unavailable_cascade(origin=origin, reason=reason, now=stamp)
            self._record_query("twin_cascade_wan_context", result.readiness)
            return result
        risk = _risk_for(len(affected), depth, known=True)
        readiness = "ready" if len(affected) > 1 else "partial"
        self._record_query("twin_cascade_wan_context", readiness)
        return CrossDeviceCascadeResult(
            origin=origin,
            origin_asset_id=asset,
            affected_asset_ids=affected,
            cascading_depth=depth,
            risk=risk,
            readiness=readiness,  # type: ignore[arg-type]
            reason="",
            confidence="inferred",
            evidence_ids=affected,
            observed_path=asset,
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
        if self._cycle_blocked():
            result = NetworkDependencyRcaResult(
                incident_id=incident_id,
                symptom_asset_ids=(),
                hypotheses=(),
                readiness="unavailable",
                reason="twin_graph_cycle",
                observed_at=stamp,
            )
            self._record_query("network_dependency_rca", result.readiness)
            return result
        symptoms: list[str] = []
        for raw in symptom_asset_ids:
            resolved = self._graph.resolve_asset(str(raw)) or str(raw).strip()
            if resolved and self._graph.has_node(resolved):
                symptoms.append(resolved)
        if not symptoms:
            result = NetworkDependencyRcaResult(
                incident_id=incident_id,
                symptom_asset_ids=(),
                hypotheses=(),
                readiness="unavailable",
                reason="symptoms_not_in_twin_graph",
                observed_at=stamp,
            )
            self._record_query("network_dependency_rca", result.readiness)
            return result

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
        self._record_query("network_dependency_rca", readiness)
        return NetworkDependencyRcaResult(
            incident_id=incident_id,
            symptom_asset_ids=tuple(symptoms),
            hypotheses=tuple(hypotheses),
            readiness=readiness,  # type: ignore[arg-type]
            reason="",
            observed_at=stamp,
        )

    def _surface_row(
        self, surface: str, *, stamp: float, graph_readiness: str, graph_reason: str
    ) -> DependencySurfaceStatus:
        queried = self._query_readiness.get(surface)
        if graph_readiness == "unavailable":
            readiness, reason = graph_readiness, graph_reason
        elif queried is None:
            readiness, reason = "partial", "twin_query_evidence_required"
        else:
            readiness, reason = queried, "twin_query_evidence"
        return DependencySurfaceStatus(
            surface=surface,
            readiness=readiness,  # type: ignore[arg-type]
            reason=reason,
            observed_at=stamp,
        )

    def surface_status(self, *, now: float | None = None) -> tuple[DependencySurfaceStatus, ...]:
        stamp = _stamp(now)
        if self._cycle_blocked():
            graph_readiness, graph_reason = "unavailable", "twin_graph_cycle"
        elif not self._graph.node_ids():
            graph_readiness, graph_reason = "unavailable", "twin_graph_empty"
        elif self._graph.edge_count() <= 0:
            graph_readiness, graph_reason = "partial", "twin_graph_nodes_without_edges"
        else:
            graph_readiness, graph_reason = "partial", "twin_graph_wired"
        return (
            self._surface_row(
                "twin_path_loss_sim",
                stamp=stamp,
                graph_readiness=graph_readiness,
                graph_reason=graph_reason,
            ),
            self._surface_row(
                "twin_cascade_wan_context",
                stamp=stamp,
                graph_readiness=graph_readiness,
                graph_reason=graph_reason,
            ),
            self._surface_row(
                "network_dependency_rca",
                stamp=stamp,
                graph_readiness=graph_readiness,
                graph_reason=graph_reason,
            ),
        )


def _drift_fingerprints(device: str, property_id: str) -> tuple[str, ...]:
    return (
        f"drift:{device}:{property_id}",
        f"{device}:{property_id}",
        f"config_drift:{device}:{property_id}",
    )


class EvidenceMemoryNetworkAdapter:
    """Memory-backed network adapter when a SqliteMemoryStore contract is satisfied."""

    def __init__(
        self,
        facts: Any,
        *,
        probe_fingerprints: Sequence[str] | None = None,
        probe_correlation_keys: Sequence[str] | None = None,
    ) -> None:
        if isinstance(facts, MemoryStoreFactsView):
            self._facts = facts
        else:
            self._facts = MemoryStoreFactsView(facts)
        self._probe_fingerprints = tuple(str(x) for x in (probe_fingerprints or ()) if str(x).strip())
        self._probe_correlation_keys = tuple(
            str(x) for x in (probe_correlation_keys or ()) if str(x).strip()
        )
        self._query_readiness: dict[str, str] = {}

    def drift_recurrence(
        self, *, device: str, property_id: str, now: float | None = None
    ) -> DriftRecurrenceResult:
        stamp = _stamp(now)
        incidents: list[Mapping[str, Any]] = []
        seen: set[str] = set()
        for fingerprint in _drift_fingerprints(device, property_id):
            for row in self._facts.list_by_fingerprint(fingerprint):
                key = str(row.get("incident_id") or row.get("id") or fingerprint)
                if key in seen:
                    continue
                seen.add(key)
                incidents.append(dict(row))
        corr: list[Mapping[str, Any]] = []
        corr_seen: set[str] = set()
        for key in (f"{device}:{property_id}", f"drift:{device}:{property_id}", device):
            for row in self._facts.list_correlations(key):
                cid = str(row.get("id") or f"{row.get('left_key')}:{row.get('right_key')}")
                if cid in corr_seen:
                    continue
                corr_seen.add(cid)
                corr.append(dict(row))
        support = len(incidents) + len(corr)
        if support == 0:
            self._query_readiness["memory_drift_recurrence"] = "unavailable"
            return DriftRecurrenceResult(
                device=device,
                property_id=property_id,
                occurrences=(),
                support_count=0,
                readiness="unavailable",
                reason="no_drift_recurrence_evidence",
                observed_at=stamp,
            )
        occurrences = tuple(incidents) + tuple({"source": "correlation", **dict(c)} for c in corr)
        readiness = "ready" if incidents or len(corr) >= 1 else "partial"
        self._query_readiness["memory_drift_recurrence"] = readiness
        return DriftRecurrenceResult(
            device=device,
            property_id=property_id,
            occurrences=occurrences,
            support_count=support,
            readiness=readiness,  # type: ignore[arg-type]
            reason="",
            observed_at=stamp,
        )

    def wan_incident_history(
        self, *, fingerprint: str, now: float | None = None
    ) -> HistoricalWanIncidentsResult:
        stamp = _stamp(now)
        incidents = [dict(r) for r in self._facts.list_by_fingerprint(fingerprint)]
        if not incidents:
            self._query_readiness["memory_wan_incident_retrieve"] = "unavailable"
            return HistoricalWanIncidentsResult(
                fingerprint=fingerprint,
                incidents=(),
                readiness="unavailable",
                reason="no_wan_incident_memory",
                observed_at=stamp,
            )
        enriched: list[Mapping[str, Any]] = []
        for inc in incidents:
            item = dict(inc)
            iid = str(item.get("incident_id") or item.get("id") or "")
            if iid:
                rca = [dict(r) for r in self._facts.list_rca(iid)]
                if rca:
                    item["rca"] = rca
            enriched.append(item)
        self._query_readiness["memory_wan_incident_retrieve"] = "ready"
        return HistoricalWanIncidentsResult(
            fingerprint=fingerprint,
            incidents=tuple(enriched),
            readiness="ready",
            reason="",
            observed_at=stamp,
        )

    def _wan_probe_evidence(self) -> bool | None:
        if not self._probe_fingerprints:
            return None
        for fingerprint in self._probe_fingerprints:
            if self._facts.list_by_fingerprint(fingerprint):
                return True
        return False

    def _drift_probe_evidence(self) -> bool | None:
        if not self._probe_correlation_keys:
            return None
        for key in self._probe_correlation_keys:
            if self._facts.list_correlations(key):
                return True
            # Drift fingerprints may be probed via the same correlation key convention.
            if self._facts.list_by_fingerprint(f"drift:{key}"):
                return True
        return False

    def _memory_surface(
        self,
        surface: str,
        *,
        stamp: float,
        probed: bool | None,
    ) -> DependencySurfaceStatus:
        queried = self._query_readiness.get(surface)
        if queried is not None:
            readiness, reason = queried, "memory_query_evidence"
        elif probed is True:
            readiness, reason = "partial", "memory_probe_hit_query_required"
        elif probed is False:
            readiness, reason = "unavailable", "memory_facts_empty"
        else:
            readiness, reason = "partial", "memory_store_wired_retrieve_required"
        return DependencySurfaceStatus(
            surface=surface,
            readiness=readiness,  # type: ignore[arg-type]
            reason=reason,
            observed_at=stamp,
        )

    def surface_status(self, *, now: float | None = None) -> tuple[DependencySurfaceStatus, ...]:
        stamp = _stamp(now)
        return (
            self._memory_surface(
                "memory_drift_recurrence",
                stamp=stamp,
                probed=self._drift_probe_evidence(),
            ),
            self._memory_surface(
                "memory_wan_incident_retrieve",
                stamp=stamp,
                probed=self._wan_probe_evidence(),
            ),
        )


class UnavailableNetworkCollector:
    """Honest empty collector — lists no identities; never invents devices."""

    def collect(self, *, target: str) -> Mapping[str, Any]:
        return {
            "identity": str(target),
            "status": "unavailable",
            "evidence": False,
            "attested": False,
            "invented_data": False,
        }

    def list_observed(self) -> tuple[Mapping[str, Any], ...]:
        return ()


def twin_adapter_for(graph: Any | None, *, registry: Any | None = None) -> Any:
    """Return Evidence twin adapter when the #31 graph contract is satisfied."""
    if graph is None or not twin_graph_contract_satisfied(graph):
        return UnavailableTwinNetworkAdapter()
    try:
        return EvidenceTwinNetworkAdapter(graph, registry=registry)
    except ValueError:
        return UnavailableTwinNetworkAdapter()


def memory_adapter_for(
    store: Any | None,
    *,
    probe_fingerprints: Sequence[str] | None = None,
    probe_correlation_keys: Sequence[str] | None = None,
) -> Any:
    """Return Evidence memory adapter when the #30 store contract is satisfied."""
    if store is None or not memory_store_contract_satisfied(store):
        return UnavailableMemoryNetworkAdapter()
    try:
        return EvidenceMemoryNetworkAdapter(
            store,
            probe_fingerprints=probe_fingerprints,
            probe_correlation_keys=probe_correlation_keys,
        )
    except ValueError:
        return UnavailableMemoryNetworkAdapter()

