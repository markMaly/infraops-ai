"""FR-10 — smart-home capability discovery.

Capability matrix for supported families. Unsupported write operations are
never attempted. Heating, access control, and security require explicit policy.
"""
from __future__ import annotations

from typing import Any

from resolver.intelligent_discovery import discovery_catalog, smart_home_actuation_blocked

# capability: observe | configure_safe | actuate_sensitive | unsupported
# live_adapter: True only when a dedicated production adapter exists.
# Non-Fibaro families remain observe_stub until live adapters ship (R6).
SMART_HOME_CAPABILITIES: dict[str, dict[str, Any]] = {
    "fibaro": {
        "family": "Fibaro HC3",
        "capabilities": ("device_health", "scene_observe", "battery", "dependency"),
        "writes": "unsupported",
        "sensitive": True,
        "policy_required_for": ("locks", "security", "heating"),
        "live_adapter": True,
        "adapter_status": "observe_adapter",
    },
    "hue": {
        "family": "Philips Hue",
        "capabilities": ("light_observe", "sensor_observe", "battery"),
        "writes": "unsupported",
        "sensitive": False,
        "policy_required_for": (),
        # Enrollment-gated HTTP observe exists (resolver/hue_health.py); live NUC still residual.
        "live_adapter": False,
        "adapter_status": "observe_stub",
        "live_http_adapter": "enrollment_gated",
        "aliases": ("philips_hue",),
    },
    "philips_hue": {
        "family": "Philips Hue",
        "capabilities": ("light_observe", "sensor_observe", "battery"),
        "writes": "unsupported",
        "sensitive": False,
        "policy_required_for": (),
        "live_adapter": False,
        "adapter_status": "observe_stub",
        "live_http_adapter": "enrollment_gated",
        "aliases": ("hue",),
        "canonical_id": "hue",
    },
    "nanoleaf": {
        "family": "Nanoleaf",
        "capabilities": ("panel_observe",),
        "writes": "unsupported",
        "sensitive": False,
        "policy_required_for": (),
        "live_adapter": False,
        "adapter_status": "observe_stub",
        "live_http_adapter": "enrollment_gated",
    },
    "tapo": {
        "family": "Tapo",
        "capabilities": ("plug_observe", "camera_observe", "battery"),
        "writes": "unsupported",
        "sensitive": True,
        "policy_required_for": ("cameras",),
        "live_adapter": False,
        "adapter_status": "observe_stub",
        "live_http_adapter": "enrollment_gated",
    },
    "netatmo": {
        "family": "Netatmo",
        "capabilities": ("heating_observe", "camera_observe", "battery"),
        "writes": "unsupported",
        "sensitive": True,
        "policy_required_for": ("heating", "cameras"),
        "live_adapter": False,
        "adapter_status": "observe_stub",
        "live_http_adapter": "enrollment_gated",
    },
    "samsung_tv": {
        "family": "Samsung TV",
        "capabilities": ("power_observe", "app_observe"),
        "writes": "unsupported",
        "sensitive": False,
        "policy_required_for": (),
        "live_adapter": False,
        "adapter_status": "observe_stub",
        "live_http_adapter": "enrollment_gated",
    },
    "nuki": {
        "family": "Nuki",
        "capabilities": ("lock_observe", "battery"),
        "writes": "unsupported",
        "sensitive": True,
        "policy_required_for": ("locks", "access_control"),
        "live_adapter": False,
        "adapter_status": "observe_stub",
        "live_http_adapter": "enrollment_gated",
    },
    "hdhomerun": {
        "family": "HDHomeRun",
        "capabilities": ("tuner_observe", "stream_observe"),
        "writes": "unsupported",
        "sensitive": False,
        "policy_required_for": (),
        "live_adapter": False,
        "adapter_status": "observe_stub",
        "live_http_adapter": "enrollment_gated",
    },
    "homebridge": {
        "family": "Homebridge",
        "capabilities": ("bridge_observe", "accessory_observe"),
        "writes": "unsupported",
        "sensitive": True,
        "policy_required_for": ("locks", "security", "heating"),
        "optional": True,
        "live_adapter": False,
        "adapter_status": "observe_stub",
    },
}


def smart_home_capability_matrix() -> dict[str, Any]:
    catalog_ids = {t["id"] for t in discovery_catalog()["targets"]}
    rows = []
    for target_id, meta in SMART_HOME_CAPABILITIES.items():
        rows.append(
            {
                "id": target_id,
                "family": meta["family"],
                "in_discovery_catalog": target_id in catalog_ids,
                "capabilities": list(meta["capabilities"]),
                "writes": meta["writes"],
                "sensitive": bool(meta["sensitive"]),
                "policy_required_for": list(meta["policy_required_for"]),
                "actuation_blocked": True
                if target_id == "homebridge"
                or meta.get("adapter_status") == "observe_stub"
                or meta.get("writes") == "unsupported"
                else smart_home_actuation_blocked(target_id),

                "optional": bool(meta.get("optional")),
                "live_adapter": bool(meta.get("live_adapter")),
                "adapter_status": meta.get("adapter_status") or "observe_stub",
                "live_http_adapter": meta.get("live_http_adapter"),
                "aliases": list(meta.get("aliases") or ()),
                "canonical_id": meta.get("canonical_id") or target_id,
            }
        )
    return {
        "ok": True,
        "integrations": rows,
        "unsupported_writes_never_attempted": True,
        "auto_act_locks_heating_cameras_security": False,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "non_fibaro_live_adapters": False,
        "id_aliases": {"hue": "philips_hue", "philips_hue": "hue"},
    }


def discover_smart_home_capabilities(
    observations: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Map observations to capability rows. Missing observations → unknown, not fabricated."""
    matrix = smart_home_capability_matrix()
    if observations is None:
        return {
            **matrix,
            "status": "unavailable",
            "observed": [],
            "reason": "observations_unavailable",
        }
    if not isinstance(observations, list):
        raise ValueError("invalid_observations")
    observed: list[dict[str, Any]] = []
    for row in observations:
        if not isinstance(row, dict):
            continue
        target = row.get("target_id") or row.get("integration") or row.get("id")
        if not isinstance(target, str):
            continue
        meta = SMART_HOME_CAPABILITIES.get(target)
        if meta is None and target == "philips_hue":
            meta = SMART_HOME_CAPABILITIES.get("hue")
            target = "hue"
        if meta is None:
            observed.append(
                {
                    "id": target,
                    "status": "unknown",
                    "capabilities": [],
                    "writes": "unsupported",
                    "note": "Unsupported integration — no write attempts.",
                }
            )
            continue
        stale = row.get("stale") is True or row.get("telemetry_stale") is True
        unavailable = row.get("available") is False or row.get("status") in (
            "unavailable",
            "offline",
            "error",
        )
        battery = row.get("battery")
        low_battery = type(battery) in (int, float) and battery < 20
        observed.append(
            {
                "id": target,
                "family": meta["family"],
                "status": "unavailable" if unavailable else ("stale" if stale else "observed"),
                "capabilities": list(meta["capabilities"]),
                "writes": "unsupported",
                "sensitive": meta["sensitive"],
                "policy_required_for": list(meta["policy_required_for"]),
                "actuation_blocked": True,
                "live_adapter": bool(meta.get("live_adapter")),
                "adapter_status": meta.get("adapter_status") or "observe_stub",
                "low_battery": low_battery,
                "integration_error": row.get("error") if isinstance(row.get("error"), str) else None,
            }
        )
    return {
        **matrix,
        "status": "observed" if observed else "empty",
        "observed": observed,
        "invented_data": False,
    }
