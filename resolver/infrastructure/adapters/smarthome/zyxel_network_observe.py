"""Real Zyxel Wi-Fi observe adapter for smart-home dependency correlation.

Read-only: projects AP status map for correlate_or_unknown. Never authorizes PoE.
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from typing import Any, Callable, Mapping

SnapshotFn = Callable[..., Mapping[str, Any]]

_AP_ONLINE = frozenset(("ONLINE", "UP", "OK"))
_AP_OFFLINE = frozenset(("OFFLINE", "DOWN", "UNREACHABLE", "DISCONNECTED"))


def _project_site_status(site: Mapping[str, Any]) -> str:
    """Project AP status from production snapshot shape. Never infer ONLINE from collection_ok."""
    if site.get("freshness") == "stale" or site.get("historical_only") is True:
        return "DOWN"
    detections = site.get("detections") if isinstance(site.get("detections"), list) else []
    if any(isinstance(d, Mapping) and d.get("kind") == "access_point_outage" for d in detections):
        return "DOWN"
    aps = site.get("access_points") if isinstance(site.get("access_points"), list) else []
    statuses = [
        str(ap.get("status") or "").strip().upper()
        for ap in aps
        if isinstance(ap, Mapping)
    ]
    if statuses:
        if any(s in _AP_OFFLINE for s in statuses):
            return "DOWN"
        if all(s in _AP_ONLINE for s in statuses):
            return "ONLINE"
        return "UNKNOWN"
    explicit = site.get("ap_status") or site.get("status")
    if isinstance(explicit, str) and explicit.strip():
        token = explicit.strip().upper()
        if token in _AP_ONLINE:
            return "ONLINE"
        if token in _AP_OFFLINE:
            return "DOWN"
        return "UNKNOWN"
    return "UNKNOWN"


class ZyxelNetworkObserveAdapter:
    """NetworkObserveStubPort over zyxel_wifi_snapshot."""

    def __init__(
        self,
        database: str | None = None,
        *,
        wifi_snapshot: SnapshotFn | None = None,
    ) -> None:
        self._database = database
        self._wifi_snapshot = wifi_snapshot

    def wifi_snapshot(self, *, now: float | None = None) -> Mapping[str, Any]:
        stamp = now if now is not None else time.time()
        if self._wifi_snapshot is not None:
            snap = (
                self._wifi_snapshot(self._database, now=stamp)
                if self._database is not None
                else self._wifi_snapshot(now=stamp)  # type: ignore[call-arg]
            )
        elif not self._database:
            return {}
        else:
            from resolver.zyxel_wifi import zyxel_wifi_snapshot

            snap = zyxel_wifi_snapshot(self._database, now=stamp)

        sites = snap.get("sites") if isinstance(snap, Mapping) else None
        out: dict[str, Any] = {}
        if not isinstance(sites, list):
            return out
        for site in sites:
            if not isinstance(site, Mapping):
                continue
            device = str(site.get("device") or site.get("site_id") or "").strip()
            if not device:
                continue
            status = _project_site_status(site)
            out[device] = {
                "status": str(status),
                "observed": site.get("observed"),
                "freshness": site.get("freshness"),
                "poe_cycle_authorized": False,
                "authority": "none",
                "automatic_write": False,
            }
        return out


def seed_zyxel_wifi_sqlite(
    database: str,
    *,
    device: str = "ap-living",
    status: str = "ONLINE",
    collection_ok: bool = True,
    observed: float | None = None,
) -> None:
    """Hermetic helper — seed zyxel_wifi_latest without live AP I/O."""
    stamp = time.time() if observed is None else float(observed)
    payload = {
        "site_id": "home",
        "ap_status": status,
        "status": status,
        "collection_ok": collection_ok,
        "ap_identity_verified": True,
        "switch_port_binding_verified": True,
        "unknown_ap_status": False,
        "detections": [],
        "clients": [],
        "authority": "none",
        "poe_cycle_authorized": False,
    }
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS zyxel_wifi_latest "
            "(device TEXT PRIMARY KEY, observed REAL, result TEXT)"
        )
        db.execute(
            "INSERT OR REPLACE INTO zyxel_wifi_latest VALUES (?,?,?)",
            (device, stamp, json.dumps(payload)),
        )
