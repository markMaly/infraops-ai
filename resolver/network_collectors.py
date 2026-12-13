"""SNMP/ARP collectors with isolated TEST_INJECT integration (FR-06 / audit R2 B).

Live fleet polling remains enrollment-gated. Hermetic collectors never invent
devices: without TEST_INJECT / enrolled fixtures they return not_configured.
Physical writes are never performed.
"""
from __future__ import annotations

import json
import os
from typing import Any


def _inject(name: str) -> Any | None:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return None
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return {"status": "invalid_inject", "reason": "inject_not_json"}


def collect_snmp_inventory(*, enrolled: bool = False) -> dict[str, Any]:
    """Return SNMP inventory from TEST_INJECT_SNMP or not_configured."""
    injected = _inject("TEST_INJECT_SNMP")
    if isinstance(injected, dict):
        devices = injected.get("devices") if isinstance(injected.get("devices"), list) else []
        return {
            "ok": True,
            "collector": "snmp",
            "status": "injected" if devices or injected.get("status") == "ok" else injected.get("status", "injected"),
            "devices": devices,
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
            "live_fleet": False,
            "source": "TEST_INJECT_SNMP",
        }
    if not enrolled:
        return {
            "ok": True,
            "collector": "snmp",
            "status": "not_configured",
            "reason": "live_collector_not_configured",
            "devices": [],
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
            "live_fleet": False,
        }
    return {
        "ok": True,
        "collector": "snmp",
        "status": "enrolled_unverified",
        "reason": "live_snmp_requires_operator_nuc",
        "devices": [],
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "live_fleet": False,
    }


def collect_arp_table(*, enrolled: bool = False) -> dict[str, Any]:
    """Return ARP table from TEST_INJECT_ARP or not_configured."""
    injected = _inject("TEST_INJECT_ARP")
    if isinstance(injected, dict):
        entries = injected.get("entries") if isinstance(injected.get("entries"), list) else []
        return {
            "ok": True,
            "collector": "arp",
            "status": "injected" if entries or injected.get("status") == "ok" else injected.get("status", "injected"),
            "entries": entries,
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
            "live_fleet": False,
            "source": "TEST_INJECT_ARP",
        }
    if not enrolled:
        return {
            "ok": True,
            "collector": "arp",
            "status": "not_configured",
            "reason": "live_collector_not_configured",
            "entries": [],
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
            "live_fleet": False,
        }
    return {
        "ok": True,
        "collector": "arp",
        "status": "enrolled_unverified",
        "reason": "live_arp_requires_operator_nuc",
        "entries": [],
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "live_fleet": False,
    }


def discovery_live_collectors(*, snmp_enrolled: bool = False, arp_enrolled: bool = False) -> dict[str, Any]:
    """Merge SNMP/ARP collector status for discovery catalog honesty."""
    snmp = collect_snmp_inventory(enrolled=snmp_enrolled)
    arp = collect_arp_table(enrolled=arp_enrolled)
    statuses = {snmp["status"], arp["status"]}
    if "injected" in statuses or "ok" in statuses:
        overall = "partial" if "not_configured" in statuses or "enrolled_unverified" in statuses else "ok"
    elif "enrolled_unverified" in statuses:
        overall = "enrolled_unverified"
    else:
        overall = "not_configured"
    return {
        "ok": True,
        "collector_status": overall,
        "live_collectors": {
            "snmp": {
                "status": snmp["status"],
                "reason": snmp.get("reason"),
                "device_count": len(snmp.get("devices") or []),
            },
            "arp": {
                "status": arp["status"],
                "reason": arp.get("reason"),
                "entry_count": len(arp.get("entries") or []),
            },
        },
        "snmp": snmp,
        "arp": arp,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
    }
