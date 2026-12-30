"""Real Fibaro HC3 read-only observe adapter — wraps fibaro_health (+ optional battery).

Never calls restart helpers or write paths. Missing DB/enrollment → unavailable rows
(honest), never invents online.
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from typing import Any, Callable, Mapping, Sequence

from resolver.domain.contracts.smarthome import (
    SmartHomeDeviceSnapshot,
    SmartHomeFailure,
    new_device_snapshot_id,
)

SnapshotFn = Callable[..., Mapping[str, Any]]


def _scaffold_family_row(
    family: str,
    device_id: str,
    *,
    now: float,
) -> SmartHomeDeviceSnapshot:
    """Catalog scaffold row — never invents online/live. Not a test double import."""
    return SmartHomeDeviceSnapshot(
        id=new_device_snapshot_id(),
        family=family,
        device_id=device_id,
        status="unavailable",
        availability="scaffold",
        adapter_status="scaffold",
        battery_percent=None,
        observed_at=now,
        evidence_class="unavailable",
        live_adapter=False,
        actuation_blocked=True,
    )


def _controller_to_snapshot(
    controller: Mapping[str, Any],
    *,
    battery_by_device: Mapping[str, float | None] | None = None,
    now: float | None = None,
) -> SmartHomeDeviceSnapshot:
    stamp = now if now is not None else time.time()
    device = str(controller.get("device") or "fibaro-unknown")
    ctrl = str(controller.get("controller") or "unavailable")
    resources = controller.get("resources") if isinstance(controller.get("resources"), list) else []

    if ctrl == "api_reachable":
        status = "online"
        availability = "enrolled"
        adapter_status = "observe_adapter"
        evidence = "observed"
        live = True
        failure = None
    elif ctrl == "stale":
        # Stale snapshot is historical — do not stamp enrolled/live.
        status = "stale"
        availability = "unavailable"
        adapter_status = "unavailable"
        evidence = "unavailable"
        live = False
        failure = SmartHomeFailure(code="fibaro_stale", message="fibaro_health_snapshot_stale")
    else:
        status = "unavailable"
        availability = "unavailable"
        adapter_status = "unavailable"
        evidence = "unavailable"
        live = False
        failure = SmartHomeFailure(
            code="fibaro_unavailable",
            message=f"controller_{ctrl}",
        )

    # Enrich status with Z-Wave / Quick App honesty from projected resources.
    zwave_down = sum(
        1
        for r in resources
        if isinstance(r, Mapping)
        and str(r.get("status") or "") in ("reported_unreachable", "not_observed", "stale")
    )
    qa_failed = sum(
        1
        for r in resources
        if isinstance(r, Mapping)
        and r.get("quick_app") is True
        and str(r.get("status") or "") in ("disabled", "reported_unreachable", "unknown")
    )
    if ctrl == "api_reachable" and (zwave_down or qa_failed):
        status = "degraded"

    battery = None
    if battery_by_device and device in battery_by_device:
        battery = battery_by_device.get(device)

    return SmartHomeDeviceSnapshot(
        id=new_device_snapshot_id(),
        family="fibaro",
        device_id=device,
        status=status,
        availability=availability,  # type: ignore[arg-type]
        adapter_status=adapter_status,  # type: ignore[arg-type]
        battery_percent=battery,
        observed_at=float(controller.get("observed") or stamp),
        evidence_class=evidence,  # type: ignore[arg-type]
        live_adapter=live,
        actuation_blocked=True,
        failure=failure,
    )


def _battery_percent(row: Mapping[str, Any]) -> float | None:
    pct = row.get("percent")
    if pct is None:
        pct = row.get("battery_percent")
    if pct is None and isinstance(row.get("battery"), Mapping):
        pct = row["battery"].get("percent")
    try:
        return float(pct) if pct is not None else None
    except (TypeError, ValueError):
        return None


def _battery_index(battery_snap: Mapping[str, Any] | None) -> dict[str, float | None]:
    """Index by sensor id and by enrolled controller/HC3 resource map."""
    out: dict[str, float | None] = {}
    if not isinstance(battery_snap, Mapping):
        return out
    devices = battery_snap.get("devices")
    if not isinstance(devices, list):
        return out
    controller_levels: dict[str, list[float]] = {}
    for row in devices:
        if not isinstance(row, Mapping):
            continue
        device = str(row.get("device") or "").strip()
        if not device:
            continue
        pct = _battery_percent(row)
        out[device] = pct
        for key in ("controller", "hc3", "parent", "gateway"):
            parent = str(row.get(key) or "").strip()
            if parent and pct is not None:
                controller_levels.setdefault(parent, []).append(pct)
        # Sensor-id rows without a controller map still stay keyed by sensor id.
    for parent, levels in controller_levels.items():
        if parent not in out and levels:
            out[parent] = min(levels)
    return out


def _sensor_battery_rows(
    battery_snap: Mapping[str, Any] | None,
    *,
    now: float,
) -> list[SmartHomeDeviceSnapshot]:
    """Surface fibaro_sensor battery rows as observe devices (honest sensor ids)."""
    rows: list[SmartHomeDeviceSnapshot] = []
    if not isinstance(battery_snap, Mapping):
        return rows
    devices = battery_snap.get("devices")
    if not isinstance(devices, list):
        return rows
    for row in devices:
        if not isinstance(row, Mapping):
            continue
        kind = str(row.get("kind") or "")
        device = str(row.get("device") or "").strip()
        if not device:
            continue
        if kind and kind not in ("fibaro_sensor", "fibaro"):
            continue
        pct = _battery_percent(row)
        status = str(row.get("status") or ("observed" if pct is not None else "unavailable"))
        rows.append(
            SmartHomeDeviceSnapshot(
                id=new_device_snapshot_id(),
                family="fibaro",
                device_id=device,
                status=status if status else "unavailable",
                availability="enrolled" if pct is not None else "unavailable",
                adapter_status="observe_adapter" if pct is not None else "unavailable",
                battery_percent=pct,
                observed_at=float(row.get("observed") or now),
                evidence_class="observed" if pct is not None else "unavailable",
                live_adapter=pct is not None,
                actuation_blocked=True,
            )
        )
    return rows


class FibaroHealthObserveAdapter:
    """SmartHomeObservePort over fibaro_health_snapshot (+ optional battery snapshot)."""

    def __init__(
        self,
        database: str | None = None,
        *,
        health_snapshot: SnapshotFn | None = None,
        battery_snapshot: SnapshotFn | None = None,
        include_scaffold_families: bool = True,
    ) -> None:
        self._database = database
        self._health_snapshot = health_snapshot
        self._battery_snapshot = battery_snapshot
        self._include_scaffold = include_scaffold_families

    def _load_health(self, *, now: float | None) -> Mapping[str, Any]:
        if self._health_snapshot is not None:
            return self._health_snapshot(self._database, now=now) if self._database is not None else self._health_snapshot(now=now)  # type: ignore[call-arg]
        if not self._database:
            return {"controllers": [], "authority": "none", "reason": "fibaro_database_required"}
        from resolver.fibaro_health import fibaro_health_snapshot

        return fibaro_health_snapshot(self._database, now=now)

    def _load_battery(self, *, now: float | None) -> Mapping[str, Any] | None:
        if self._battery_snapshot is not None:
            if self._database is None:
                return self._battery_snapshot(now=now)  # type: ignore[call-arg]
            return self._battery_snapshot(self._database, now=now)
        if not self._database:
            return None
        try:
            from resolver.smarthome_battery import smarthome_battery_snapshot

            return smarthome_battery_snapshot(self._database, now=now)
        except Exception:
            return None

    def list_devices(self, *, now: float | None = None) -> Sequence[SmartHomeDeviceSnapshot]:
        stamp = now if now is not None else time.time()
        health = self._load_health(now=stamp)
        controllers = health.get("controllers") if isinstance(health, Mapping) else None
        battery_snap = self._load_battery(now=stamp)
        battery_idx = _battery_index(battery_snap)
        rows: list[SmartHomeDeviceSnapshot] = []
        controller_ids: list[str] = []
        if isinstance(controllers, list) and controllers:
            for ctrl in controllers:
                if isinstance(ctrl, Mapping):
                    snap = _controller_to_snapshot(ctrl, battery_by_device=battery_idx, now=stamp)
                    rows.append(snap)
                    controller_ids.append(snap.device_id)
        elif self._include_scaffold:
            # Honest empty: no enrollment / no table — do not invent Fibaro online.
            pass

        # Attach unmatched fibaro_sensor batteries to the sole HC3, else emit sensor rows.
        sensor_rows = _sensor_battery_rows(battery_snap, now=stamp)
        attached_ids = {r.device_id for r in rows}
        unmatched = [r for r in sensor_rows if r.device_id not in attached_ids]
        if unmatched and len(controller_ids) == 1:
            hc3 = controller_ids[0]
            levels = [r.battery_percent for r in unmatched if r.battery_percent is not None]
            if levels:
                for i, row in enumerate(rows):
                    if row.device_id == hc3 and row.battery_percent is None:
                        rows[i] = SmartHomeDeviceSnapshot(
                            id=row.id,
                            family=row.family,
                            device_id=row.device_id,
                            status=row.status,
                            availability=row.availability,
                            adapter_status=row.adapter_status,
                            battery_percent=min(levels),
                            observed_at=row.observed_at,
                            evidence_class=row.evidence_class,
                            live_adapter=row.live_adapter,
                            actuation_blocked=True,
                            failure=row.failure,
                        )
                        break
        for sensor in unmatched:
            if sensor.device_id not in {r.device_id for r in rows}:
                rows.append(sensor)

        # Non-Fibaro families remain scaffold/unavailable. Production adapter
        # must not import test-only in_memory doubles.
        if self._include_scaffold:
            from resolver.domain.contracts.smarthome import SCAFFOLD_FAMILIES

            for family in sorted(SCAFFOLD_FAMILIES - {"philips_hue"}):
                rows.append(_scaffold_family_row(family, f"{family}-scaffold", now=stamp))
        return tuple(rows)

    def get_device(
        self, device_id: str, *, now: float | None = None
    ) -> SmartHomeDeviceSnapshot | None:
        for row in self.list_devices(now=now):
            if row.device_id == device_id:
                return row
        return None

    def fibaro_resource_diagnostics(
        self, *, now: float | None = None
    ) -> Mapping[str, Any]:
        """Z-Wave / Quick App (automation) diagnostics from health projection."""
        stamp = now if now is not None else time.time()
        health = self._load_health(now=stamp)
        controllers = health.get("controllers") if isinstance(health, Mapping) else []
        zwave_issues: list[dict[str, Any]] = []
        automation_failures: list[dict[str, Any]] = []
        if isinstance(controllers, list):
            for ctrl in controllers:
                if not isinstance(ctrl, Mapping):
                    continue
                device = str(ctrl.get("device") or "")
                for res in ctrl.get("resources") or []:
                    if not isinstance(res, Mapping):
                        continue
                    status = str(res.get("status") or "")
                    rid = res.get("id")
                    if status in ("reported_unreachable", "not_observed", "stale"):
                        zwave_issues.append(
                            {
                                "device": device,
                                "resource_id": rid,
                                "status": status,
                                "kind": "zwave_availability",
                            }
                        )
                    if res.get("quick_app") is True and status in (
                        "disabled",
                        "reported_unreachable",
                        "unknown",
                        "stale",
                    ):
                        automation_failures.append(
                            {
                                "device": device,
                                "resource_id": rid,
                                "status": status,
                                "kind": "automation_failure",
                            }
                        )
        return {
            "zwave_issues": zwave_issues,
            "automation_failures": automation_failures,
            "authority": "none",
            "physical_writes": False,
            "actuation_blocked": True,
            "observed_at": stamp,
            "invented_data": False,
        }


def seed_fibaro_health_sqlite(
    database: str,
    *,
    device: str = "hc3-home",
    controller: str = "api_reachable",
    resources: Sequence[Mapping[str, Any]] | None = None,
    observed: float | None = None,
) -> None:
    """Hermetic helper — seed fibaro_health_latest without live HTTP."""
    stamp = time.time() if observed is None else float(observed)
    res = list(resources) if resources is not None else [
        {"id": 1, "status": "reported_reachable", "quick_app": False},
        {"id": 2, "status": "reported_reachable", "quick_app": True},
    ]
    payload = {
        "controller": controller,
        "resources": res,
        "authority": "none",
        "automatic_repair": False,
    }
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS fibaro_health_latest "
            "(device TEXT PRIMARY KEY, observed REAL, result TEXT)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS fibaro_health_history "
            "(seq INTEGER PRIMARY KEY, device TEXT, resource INTEGER, status TEXT, observed REAL)"
        )
        db.execute(
            "INSERT OR REPLACE INTO fibaro_health_latest VALUES (?,?,?)",
            (device, stamp, json.dumps(payload)),
        )
