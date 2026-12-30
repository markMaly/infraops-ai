"""Topology bridge — reuses topology_graph_snapshot, never invents physical confirmation."""
from __future__ import annotations

import time
from typing import Any, Callable, Mapping


class TopologyBridge:
    def __init__(
        self,
        *,
        database: str | None = None,
        snapshot_fn: Callable[..., Mapping[str, Any]] | None = None,
    ) -> None:
        self.database = database
        self._snapshot_fn = snapshot_fn

    def snapshot(self, *, now: float | None = None) -> Mapping[str, Any]:
        stamp = time.time() if now is None else float(now)
        if self._snapshot_fn is not None:
            try:
                snap = self._snapshot_fn(now=stamp)
            except TypeError:
                snap = self._snapshot_fn()
            return dict(snap or {})
        if not self.database:
            return {
                "nodes": [],
                "edges": [],
                "authority": "none",
                "physical_attachment_verified": False,
                "generated_at": stamp,
            }
        from resolver.topology_graph import topology_graph_snapshot

        snap = topology_graph_snapshot(self.database)
        snap["authority"] = "none"
        snap["physical_attachment_verified"] = False
        return snap
