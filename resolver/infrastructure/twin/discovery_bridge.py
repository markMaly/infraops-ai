"""Bridge to existing intelligent_discovery — no duplicate asset models."""
from __future__ import annotations

import time
from typing import Any, Callable, Mapping, Sequence


class DiscoveryBridge:
    """Read-only discovery port wrapping intelligent_discovery / injectables."""

    def __init__(
        self,
        *,
        database: str | None = None,
        discover_fn: Callable[..., Mapping[str, Any]] | None = None,
        inventory_fn: Callable[..., Sequence[Mapping[str, Any]]] | None = None,
    ) -> None:
        self.database = database
        self._discover_fn = discover_fn
        self._inventory_fn = inventory_fn

    def discover(self, *, now: float | None = None) -> list[Mapping[str, Any]]:
        stamp = time.time() if now is None else float(now)
        rows: list[Mapping[str, Any]] = []

        if self._inventory_fn is not None:
            try:
                for row in self._inventory_fn() or []:
                    if isinstance(row, Mapping):
                        payload = dict(row)
                        # DISC-CALLER-OBS: inventory is not an observer. Strip caller
                        # observed labels/timestamps; never promote missing class.
                        payload["confidence_class"] = "unknown"
                        payload.pop("observed", None)
                        payload.pop("observed_at", None)
                        payload.pop("last_seen", None)
                        rows.append(payload)
                if rows:
                    return rows
            except Exception:
                pass

        if self._discover_fn is not None:
            try:
                snap = self._discover_fn(now=stamp) or {}
            except TypeError:
                snap = self._discover_fn() or {}
            except Exception:
                snap = {}
            return self._normalize_snapshot(snap, stamp)

        # Default: intelligent_discovery catalog + optional DB inventory.
        try:
            from resolver.intelligent_discovery import discovery_catalog, list_discovery_inventory

            catalog = discovery_catalog()
            for target in catalog.get("targets") or []:
                if not isinstance(target, Mapping):
                    continue
                rows.append(
                    {
                        "id": target.get("id"),
                        "adapter_id": target.get("id"),
                        "name": target.get("family") or target.get("id"),
                        "kind": target.get("category") or "unknown",
                        "device_class": target.get("classifier") or "unknown",
                        "link_type": target.get("link") or "unknown",
                        "status": "unknown",
                        "confidence_class": "unknown",
                        "basis": "discovery_catalog",
                        "authority": "none",
                    }
                )
            if self.database:
                try:
                    inv = list_discovery_inventory(self.database)
                except Exception:
                    inv = None
                if isinstance(inv, Mapping):
                    for asset in inv.get("assets") or inv.get("inventory") or inv.get("rows") or []:
                        if isinstance(asset, Mapping):
                            payload = dict(asset)
                            payload["confidence_class"] = "unknown"
                            payload.pop("observed", None)
                            payload.pop("observed_at", None)
                            payload.pop("last_seen", None)
                            rows.append(payload)
                elif isinstance(inv, list):
                    for asset in inv:
                        if isinstance(asset, Mapping):
                            payload = dict(asset)
                            payload["confidence_class"] = "unknown"
                            payload.pop("observed", None)
                            payload.pop("observed_at", None)
                            payload.pop("last_seen", None)
                            rows.append(payload)
        except Exception:
            return rows
        return rows

    @staticmethod
    def _normalize_snapshot(snap: Mapping[str, Any], stamp: float) -> list[Mapping[str, Any]]:
        out: list[Mapping[str, Any]] = []
        for key in ("assets", "inventory", "targets", "devices"):
            for row in snap.get(key) or []:
                if isinstance(row, Mapping):
                    payload = dict(row)
                    payload["confidence_class"] = "unknown"
                    payload.pop("observed", None)
                    payload.pop("observed_at", None)
                    payload.pop("last_seen", None)
                    out.append(payload)
        return out
