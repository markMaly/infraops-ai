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
            # Prefer explicit AP status fields; fall back to collection_ok honesty.
            status = site.get("ap_status") or site.get("status")
            if status is None:
                if site.get("freshness") == "stale" or site.get("historical_only") is True:
                    status = "DOWN"
                elif site.get("collection_ok") is True and site.get("unknown_ap_status") is not True:
                    status = "ONLINE"
                else:
                    status = "DOWN"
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
