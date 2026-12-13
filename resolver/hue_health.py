"""Read-only Philips Hue Bridge observe (FR-10 / R6+).

Enrollment-gated HTTPS GET of lights inventory. Never actuates. Hermetic tests
inject ``reader=``. Live bridge acceptance remains operator/NUC-blocked.
"""
from __future__ import annotations

import json
import re
import ssl
import urllib.request
from typing import Any, Callable
from urllib.parse import urlsplit


class HueHealthNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None


def hue_health_enrollment(entries: list | None) -> list[dict[str, Any]]:
    """Validate Hue observe enrollment rows.

    Each entry: ``{"device": "...", "endpoint": "https://bridge", "username": "token"}``.
    Endpoint must be HTTPS origin only (no path/query/userinfo).
    """
    if not isinstance(entries, list) or len(entries) > 8:
        raise ValueError("Invalid Hue enrollment")
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Invalid Hue target")
        device = entry.get("device")
        endpoint = entry.get("endpoint")
        username = entry.get("username")
        if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", device):
            raise ValueError("Invalid Hue device id")
        if device in seen:
            raise ValueError("Duplicate Hue device")
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", username):
            raise ValueError("Invalid Hue username token")
        if not isinstance(endpoint, str):
            raise ValueError("Invalid Hue endpoint")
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
                "device": device,
                "endpoint": endpoint.rstrip("/"),
                "username": username,
                "ca_file": entry.get("ca_file") if isinstance(entry.get("ca_file"), str) else None,
            }
        )
    return result


def hue_health_read(spec: dict[str, Any], *, timeout: float = 8.0) -> list[dict[str, Any]]:
    """GET ``/api/{username}/lights`` — observe only."""
    url = f"{spec['endpoint']}/api/{spec['username']}/lights"
    context = ssl.create_default_context(cafile=spec.get("ca_file"))
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        HueHealthNoRedirect(),
        urllib.request.HTTPSHandler(context=context),
    )
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    with opener.open(req, timeout=timeout) as response:
        if response.status != 200:
            raise ValueError("Hue response unavailable")
        raw = response.read(2097153)
    if len(raw) > 2097152:
        raise ValueError("Hue response limit")
    data = json.loads(raw)
    if not isinstance(data, dict) or len(data) > 1000:
        raise ValueError("Invalid Hue lights inventory")
    lights: list[dict[str, Any]] = []
    for light_id, body in data.items():
        if not isinstance(light_id, str) or not isinstance(body, dict):
            continue
        state = body.get("state") if isinstance(body.get("state"), dict) else {}
        lights.append(
            {
                "id": light_id[:64],
                "reachable": state.get("reachable") if isinstance(state.get("reachable"), bool) else None,
                "on": state.get("on") if isinstance(state.get("on"), bool) else None,
                # Name is observational only — never used for writes.
                "name": body.get("name") if isinstance(body.get("name"), str) else None,
            }
        )
    return lights


def hue_health_project(lights: list[dict[str, Any]] | None) -> dict[str, Any]:
    rows = lights if isinstance(lights, list) else []
    reachable = sum(1 for r in rows if r.get("reachable") is True)
    unreachable = sum(1 for r in rows if r.get("reachable") is False)
    return {
        "bridge": "api_reachable",
        "lights": [
            {
                "id": r.get("id"),
                "reachable": r.get("reachable"),
                "on": r.get("on"),
                "name": r.get("name"),
            }
            for r in rows
            if isinstance(r, dict)
        ],
        "reachable_count": reachable,
        "unreachable_count": unreachable,
        "authority": "none",
        "automatic_write": False,
        "physical_writes": False,
        "observe_only": True,
    }


def hue_health_observe(
    enrollment: list | None,
    *,
    reader: Callable[[dict[str, Any]], list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Observe enrolled Hue bridges. Missing enrollment → not configured."""
    if not enrollment:
        return {
            "status": "Not configured",
            "reason": "live_collector_not_configured",
            "bridges": [],
            "authority": "none",
            "automatic_write": False,
            "physical_writes": False,
            "observe_only": True,
            "live_adapter": False,
            "adapter_status": "observe_stub",
        }
    specs = hue_health_enrollment(enrollment)
    read = reader or hue_health_read
    bridges: list[dict[str, Any]] = []
    for spec in specs:
        try:
            projected = hue_health_project(read(spec))
            bridges.append({"device": spec["device"], **projected})
        except Exception as exc:  # noqa: BLE001 — observe path never raises to caller
            bridges.append(
                {
                    "device": spec["device"],
                    "bridge": "unavailable",
                    "lights": [],
                    "reachable_count": 0,
                    "unreachable_count": 0,
                    "error": type(exc).__name__,
                    "authority": "none",
                    "automatic_write": False,
                    "physical_writes": False,
                    "observe_only": True,
                }
            )
    ok = any(b.get("bridge") == "api_reachable" for b in bridges)
    return {
        "status": "ok" if ok else "Degraded",
        "bridges": bridges,
        "authority": "none",
        "automatic_write": False,
        "physical_writes": False,
        "observe_only": True,
        "live_adapter": True,
        "adapter_status": "observe_adapter",
        "writes_disabled": True,
    }
