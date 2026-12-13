"""Enrollment-gated HTTPS observe for Nanoleaf / Tapo / Nuki (FR-10 / R6+).

Mirrors Hue discipline: HTTPS origin enrollment, injectable ``reader=``, never
actuates. Live device/NUC acceptance remains operator-blocked.
"""
from __future__ import annotations

import json
import re
import ssl
import urllib.request
from typing import Any, Callable
from urllib.parse import urlsplit

FAMILY_SPECS: dict[str, dict[str, Any]] = {
    "nanoleaf": {
        "path_template": "/api/v1/{token}/",
        "auth_header": None,
        "token_field": "token",
        "inventory_key": "panels",
    },
    "tapo": {
        "path_template": "/app/device",
        "auth_header": "Authorization",
        "token_field": "token",
        "inventory_key": "devices",
    },
    "nuki": {
        "path_template": "/list",
        "auth_header": "Authorization",
        "token_field": "token",
        "inventory_key": "locks",
    },
    "netatmo": {
        "path_template": "/api/gethomedata",
        "auth_header": "Authorization",
        "token_field": "token",
        "inventory_key": "devices",
    },
    "samsung_tv": {
        "path_template": "/api/v2/",
        "auth_header": None,
        "token_field": "token",
        "inventory_key": "services",
    },
    "hdhomerun": {
        "path_template": "/discover.json",
        "auth_header": None,
        "token_field": "token",
        "inventory_key": "tuners",
    },
}


class SmartHomeObserveNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None


def smarthome_http_enrollment(family: str, entries: list | None) -> list[dict[str, Any]]:
    if family not in FAMILY_SPECS:
        raise ValueError("Unsupported smart-home observe family")
    if not isinstance(entries, list) or len(entries) > 8:
        raise ValueError("Invalid smart-home enrollment")
    token_field = FAMILY_SPECS[family]["token_field"]
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Invalid smart-home target")
        device = entry.get("device")
        endpoint = entry.get("endpoint")
        token = entry.get(token_field) or entry.get("username") or entry.get("token")
        if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", device):
            raise ValueError("Invalid smart-home device id")
        if device in seen:
            raise ValueError("Duplicate smart-home device")
        # HDHomeRun / some TVs are origin-only observe (token optional placeholder).
        if token is None and family in ("hdhomerun", "samsung_tv"):
            token = "anonymous0"
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{8,128}", token):
            raise ValueError("Invalid smart-home token")
        if not isinstance(endpoint, str):
            raise ValueError("Invalid smart-home endpoint")
        parsed = urlsplit(endpoint)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in ("", "/")
        ):
            raise ValueError("Invalid enrolled HTTPS origin")
        seen.add(device)
        result.append(
            {
                "family": family,
                "device": device,
                "endpoint": endpoint.rstrip("/"),
                "token": token,
                "ca_file": entry.get("ca_file") if isinstance(entry.get("ca_file"), str) else None,
            }
        )
    return result


def smarthome_http_read(spec: dict[str, Any], *, timeout: float = 8.0) -> Any:
    family = spec["family"]
    meta = FAMILY_SPECS[family]
    path = meta["path_template"].format(token=spec["token"])
    url = spec["endpoint"] + path
    headers = {"Accept": "application/json"}
    if meta["auth_header"]:
        headers[meta["auth_header"]] = f"Bearer {spec['token']}"
    context = ssl.create_default_context(cafile=spec.get("ca_file"))
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        SmartHomeObserveNoRedirect(),
        urllib.request.HTTPSHandler(context=context),
    )
    req = urllib.request.Request(url, headers=headers, method="GET")
    with opener.open(req, timeout=timeout) as response:
        if response.status != 200:
            raise ValueError(f"{family}_response_unavailable")
        raw = response.read(2097153)
    if len(raw) > 2097152:
        raise ValueError(f"{family}_response_limit")
    return json.loads(raw)


def smarthome_http_project(family: str, payload: Any) -> dict[str, Any]:
    """Project vendor payloads to RO rows — never retain write affordances."""
    items: list[dict[str, Any]] = []
    if family == "nanoleaf":
        panels = payload.get("panelLayout", {}).get("layout", {}).get("positionData") if isinstance(payload, dict) else None
        if isinstance(panels, list):
            for panel in panels[:256]:
                if not isinstance(panel, dict):
                    continue
                items.append({"id": panel.get("panelId"), "reachable": True})
        elif isinstance(payload, dict):
            # Mock / summary shape: {"panels": [...]}
            for panel in payload.get("panels") or []:
                if isinstance(panel, dict):
                    items.append(
                        {
                            "id": panel.get("id"),
                            "reachable": panel.get("reachable")
                            if isinstance(panel.get("reachable"), bool)
                            else True,
                        }
                    )
    elif family == "tapo":
        rows = payload.get("devices") if isinstance(payload, dict) else payload
        if isinstance(rows, list):
            for row in rows[:256]:
                if isinstance(row, dict):
                    items.append(
                        {
                            "id": row.get("id") or row.get("device_id"),
                            "reachable": row.get("reachable")
                            if isinstance(row.get("reachable"), bool)
                            else None,
                            "kind": row.get("kind") or row.get("type"),
                        }
                    )
    elif family == "nuki":
        rows = payload if isinstance(payload, list) else (payload.get("locks") if isinstance(payload, dict) else [])
        if isinstance(rows, list):
            for row in rows[:64]:
                if isinstance(row, dict):
                    items.append(
                        {
                            "id": row.get("nukiId") or row.get("id"),
                            "reachable": row.get("reachable")
                            if isinstance(row.get("reachable"), bool)
                            else None,
                            "battery": row.get("batteryCritical"),
                        }
                    )
    elif family in ("netatmo", "samsung_tv", "hdhomerun"):
        key = FAMILY_SPECS[family]["inventory_key"]
        rows = payload.get(key) if isinstance(payload, dict) else payload
        if isinstance(rows, list):
            for row in rows[:256]:
                if isinstance(row, dict):
                    items.append(
                        {
                            "id": row.get("id") or row.get("DeviceID") or row.get("name"),
                            "reachable": row.get("reachable")
                            if isinstance(row.get("reachable"), bool)
                            else None,
                        }
                    )
        elif isinstance(payload, dict) and family == "hdhomerun":
            # Single-device discover.json shape.
            items.append(
                {
                    "id": payload.get("DeviceID") or payload.get("FriendlyName"),
                    "reachable": True if payload.get("DeviceID") else None,
                }
            )
    reachable = sum(1 for r in items if r.get("reachable") is True)
    unreachable = sum(1 for r in items if r.get("reachable") is False)
    return {
        "family": family,
        "controller": "api_reachable",
        "items": items,
        "reachable_count": reachable,
        "unreachable_count": unreachable,
        "authority": "none",
        "automatic_write": False,
        "physical_writes": False,
        "observe_only": True,
    }


def smarthome_http_observe(
    family: str,
    enrollment: list | None,
    *,
    reader: Callable[[dict[str, Any]], Any] | None = None,
) -> dict[str, Any]:
    if family not in FAMILY_SPECS:
        raise ValueError("Unsupported smart-home observe family")
    if not enrollment:
        return {
            "status": "Not configured",
            "reason": "live_collector_not_configured",
            "devices": [],
            "authority": "none",
            "automatic_write": False,
            "physical_writes": False,
            "observe_only": True,
            "live_adapter": False,
            "adapter_status": "observe_stub",
            "writes_disabled": True,
        }
    specs = smarthome_http_enrollment(family, enrollment)
    read = reader or smarthome_http_read
    devices: list[dict[str, Any]] = []
    for spec in specs:
        try:
            projected = smarthome_http_project(family, read(spec))
            devices.append({"device": spec["device"], **projected})
        except Exception as exc:  # noqa: BLE001
            devices.append(
                {
                    "device": spec["device"],
                    "family": family,
                    "controller": "unavailable",
                    "items": [],
                    "reachable_count": 0,
                    "unreachable_count": 0,
                    "error": type(exc).__name__,
                    "authority": "none",
                    "automatic_write": False,
                    "physical_writes": False,
                    "observe_only": True,
                }
            )
    ok = any(d.get("controller") == "api_reachable" for d in devices)
    return {
        "status": "ok" if ok else "Degraded",
        "devices": devices,
        "authority": "none",
        "automatic_write": False,
        "physical_writes": False,
        "observe_only": True,
        "live_adapter": True,
        "adapter_status": "observe_adapter",
        "writes_disabled": True,
    }
