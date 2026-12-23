"""Live dependency graph over twin registry — logical plane.

Physical adjacency (LLDP/CDP) is never treated as an authorization dependency.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Mapping

from resolver.domain.contracts.catalog import DependencyEdge
from resolver.domain.contracts.twin import TwinAssetState, TwinConfidence, TwinLink
from resolver.domain.twin.registry import UnifiedAssetRegistry


@dataclass
class TwinDependencyGraph:
    """Directed dependency graph for blast-radius / RCA."""

    nodes: set[str] = field(default_factory=set)
    # parent -> children (impact flows parent failure → children)
    forward: dict[str, set[str]] = field(default_factory=dict)
    # child -> parents
    reverse: dict[str, set[str]] = field(default_factory=dict)
    edge_meta: dict[tuple[str, str], TwinConfidence] = field(default_factory=dict)

    def add_edge(self, parent: str, child: str, *, confidence: TwinConfidence = "observed") -> None:
        if parent == child:
            raise ValueError("dependency_self_loop")
        self.nodes.add(parent)
        self.nodes.add(child)
        self.forward.setdefault(parent, set()).add(child)
        self.reverse.setdefault(child, set()).add(parent)
        self.edge_meta[(parent, child)] = confidence

    def descendants(self, root: str) -> set[str]:
        affected = set()
        todo = [root]
        while todo:
            node = todo.pop()
            if node in affected:
                continue
            affected.add(node)
            todo.extend(self.forward.get(node, ()))
        return affected

    def ancestors(self, leaf: str) -> set[str]:
        seen = set()
        todo = [leaf]
        while todo:
            node = todo.pop()
            if node in seen:
                continue
            seen.add(node)
            todo.extend(self.reverse.get(node, ()))
        return seen

    def cascading_depth(self, root: str) -> int:
        depth = {root: 0}
        todo = [root]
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

    def assert_acyclic(self) -> None:
        indegree = {n: 0 for n in self.nodes}
        for parent, children in self.forward.items():
            for child in children:
                indegree[child] = indegree.get(child, 0) + 1
                indegree.setdefault(parent, indegree.get(parent, 0))
        queue = [n for n, d in indegree.items() if d == 0]
        visited = 0
        while queue:
            node = queue.pop()
            visited += 1
            for child in self.forward.get(node, ()):
                indegree[child] -= 1
                if indegree[child] == 0:
                    queue.append(child)
        if visited != len(self.nodes):
            raise ValueError("dependency_cycle")


def build_live_dependency_graph(
    registry: UnifiedAssetRegistry,
    *,
    enrolled_dependencies: Mapping[str, Iterable[str]] | None = None,
    include_logical_links: bool = True,
) -> TwinDependencyGraph:
    """Build graph from enrolled deps + logical twin links. Physical links excluded."""
    graph = TwinDependencyGraph()
    for state in registry.assets():
        graph.nodes.add(state.asset.id)

    # Administrator-enrolled: name/adapter keyed map → asset ids.
    enrolled = enrolled_dependencies or {}
    name_index = {s.asset.name: s.asset.id for s in registry.assets()}
    adapter_index = {s.adapter_id: s.asset.id for s in registry.assets() if s.adapter_id}

    def resolve(token: str) -> str | None:
        if token in name_index:
            return name_index[token]
        if token in adapter_index:
            return adapter_index[token]
        # Already an asset id?
        if registry.get(token):
            return token
        return None

    for child_key, parents in enrolled.items():
        child_id = resolve(str(child_key))
        if child_id is None:
            continue
        for parent_key in parents:
            parent_id = resolve(str(parent_key))
            if parent_id is None:
                continue
            # DT-H4: admin enrollment is not observed-class evidence.
            graph.add_edge(parent_id, child_id, confidence="inferred")

    if include_logical_links:
        for link in registry.links():
            if link.plane != "logical":
                continue
            if link.relation in ("enrolled_dependency", "depends_on", "mandatory", "optional", "redundant"):
                # Link direction: source depends on target → target failure impacts source
                # TwinLink: source_asset_id → target_asset_id as dependency edge parent=target
                if link.relation == "depends_on" or link.relation.endswith("dependency"):
                    graph.add_edge(
                        link.target_asset_id,
                        link.source_asset_id,
                        confidence=link.confidence,
                    )
                else:
                    graph.add_edge(
                        link.source_asset_id,
                        link.target_asset_id,
                        confidence=link.confidence,
                    )

    graph.assert_acyclic()
    return graph


def dependency_edges_from_graph(graph: TwinDependencyGraph) -> tuple[DependencyEdge, ...]:
    edges: list[DependencyEdge] = []
    for (parent, child), conf in sorted(graph.edge_meta.items()):
        edges.append(
            DependencyEdge(
                id=f"dep_{parent}_{child}",
                source_asset_id=parent,
                target_asset_id=child,
                relation="depends_on",
                lifecycle="observed" if conf == "observed" else "stale" if conf == "stale" else "draft",
            )
        )
    return tuple(edges)


def assets_by_health(assets: Iterable[TwinAssetState], status: str) -> tuple[TwinAssetState, ...]:
    return tuple(a for a in assets if a.health == status)
