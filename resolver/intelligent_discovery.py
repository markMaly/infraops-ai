"""V2.38 F2 — Intelligent Infrastructure Discovery.

Read-only auto-discovery catalog and classification for known fleet surfaces.
Never enrolls devices, never authorizes writes, never invents observations.
Unknown stays unknown when evidence is unavailable.
"""
from __future__ import annotations

import re
import sqlite3
import time
from contextlib import closing
from dataclasses import asdict, dataclass
from typing import Any

from .device_classification import (
    DEVICE_CLASSES,
    classify_evidence,
    device_classification_enrollment,
)

# Catalog entries operators expect under F2. Status is observational capacity,
# not proof that a live instance exists in this install.
DISCOVERY_TARGETS: tuple[dict[str, Any], ...] = (
    {"id": "mikrotik_ccr", "family": "MikroTik CCR", "category": "routing", "link": "wired", "classifier": "network_infrastructure"},
    {"id": "mikrotik_crs", "family": "MikroTik CRS", "category": "switching", "link": "wired", "classifier": "network_infrastructure"},
    {"id": "zyxel_ap", "family": "Zyxel AP", "category": "wifi", "link": "wireless", "classifier": "network_infrastructure"},
    {"id": "starlink", "family": "Starlink", "category": "wan", "link": "wired", "classifier": "network_infrastructure"},
    {"id": "teltonika", "family": "Teltonika", "category": "wan", "link": "wired", "classifier": "network_infrastructure"},
    {"id": "qnap", "family": "QNAP", "category": "storage", "link": "wired", "classifier": "nas"},
    {"id": "technitium", "family": "Technitium", "category": "dns", "link": "wired", "classifier": "server"},
    {"id": "fibaro", "family": "Fibaro", "category": "smarthome", "link": "wired", "classifier": "smart_home_controller"},
    {"id": "raspberry_pi", "family": "Raspberry Pi", "category": "compute", "link": "wired", "classifier": "raspberry_pi"},
    {"id": "docker", "family": "Docker", "category": "runtime", "link": "local", "classifier": "server"},
    {"id": "ubuntu", "family": "Ubuntu", "category": "compute", "link": "wired", "classifier": "server"},
    {"id": "grafana", "family": "Grafana", "category": "observability", "link": "wired", "classifier": "server"},
    {"id": "prometheus", "family": "Prometheus", "category": "observability", "link": "wired", "classifier": "server"},
    {"id": "loki", "family": "Loki", "category": "observability", "link": "wired", "classifier": "server"},
    {"id": "cloudflare_tunnel", "family": "Cloudflare Tunnel", "category": "edge", "link": "internet", "classifier": "server"},
    {"id": "plex", "family": "Plex", "category": "media", "link": "wired", "classifier": "media"},
    {"id": "hdhomerun", "family": "HDHomeRun", "category": "media", "link": "wired", "classifier": "media"},
    {"id": "hue", "family": "Philips Hue", "category": "smarthome", "link": "wireless", "classifier": "iot"},
    {"id": "nanoleaf", "family": "Nanoleaf", "category": "smarthome", "link": "wireless", "classifier": "iot"},
    {"id": "netatmo", "family": "Netatmo", "category": "smarthome", "link": "wireless", "classifier": "iot"},
    {"id": "tapo", "family": "Tapo", "category": "smarthome", "link": "wireless", "classifier": "iot"},
    {"id": "samsung_tv", "family": "Samsung TV", "category": "media", "link": "wireless", "classifier": "media"},
    {"id": "nuki", "family": "Nuki", "category": "smarthome", "link": "wireless", "classifier": "iot"},
)

_HOST = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_ID = re.compile(r"[A-Za-z0-9_.-]{1,64}")

INVENTORY_SCHEMA = """
CREATE TABLE IF NOT EXISTS intelligent_discovery_inventory (
  identity_key TEXT PRIMARY KEY,
  target_id TEXT,
  hostname TEXT,
  mac TEXT,
  link_type TEXT,
  device_class TEXT NOT NULL,
  confidence REAL NOT NULL,
  basis TEXT NOT NULL,
  dependencies TEXT NOT NULL,
  status TEXT NOT NULL,
  observed REAL NOT NULL
)
"""


@dataclass(frozen=True)
class DiscoveredAsset:
    identity_key: str
    target_id: str | None
    hostname: str | None
    mac: str | None
    link_type: str  # wired | wireless | local | internet | unknown
    device_class: str
    confidence: float
    basis: str
    dependencies: tuple[str, ...]
    status: str  # observed | enrolled | unknown | unavailable
    auto_enroll: bool = False
    authority: str = "none"
    read_only: bool = True


def discovery_catalog() -> dict[str, Any]:
    # FR-06: prefer network_collectors (TEST_INJECT / enrollment honesty).
    # Embed-safe: flattened upgrades strip package imports — use globals first.
    collectors: dict[str, Any] | None = None
    fn = globals().get("discovery_live_collectors")
    if not callable(fn):
        try:
            from resolver.network_collectors import discovery_live_collectors as fn
        except Exception:
            fn = None
    try:
        collectors = fn() if callable(fn) else None
    except Exception:
        collectors = None
    live = (
        collectors.get("live_collectors")
        if isinstance(collectors, dict)
        else {
            "snmp": {"status": "not_configured", "reason": "live_collector_not_configured"},
            "arp": {"status": "not_configured", "reason": "live_collector_not_configured"},
        }
    )
    status = (
        collectors.get("collector_status")
        if isinstance(collectors, dict)
        else "not_configured"
    )
    # BUG-FR-041: never hardcode invented_data=False when collectors are inject/synthetic.
    invented = False
    if isinstance(collectors, dict) and collectors.get("invented_data") is True:
        invented = True
    status_l = str(status or "").lower()
    if status_l in ("injected", "inject", "partial") or status_l.startswith("inject"):
        invented = True
    if isinstance(live, dict):
        for row in live.values():
            if isinstance(row, dict) and (
                row.get("invented_data") is True
                or str(row.get("status") or "").lower() in ("injected", "inject")
                or str(row.get("source") or "").startswith("TEST_INJECT")
            ):
                invented = True
                break
    return {
        "schema": 1,
        "feature": "F2",
        "read_only_default": True,
        "auto_enroll": False,
        "physical_writes": False,
        "targets": [dict(row) for row in DISCOVERY_TARGETS],
        "device_classes": sorted(DEVICE_CLASSES),
        "authority": "none",
        "invented_data": invented,
        "live_collectors": live,
        "collector_status": status,
    }


def match_target(hostname: str | None, vendor_hint: str | None = None) -> str | None:
    blob = " ".join(
        part.lower()
        for part in (hostname or "", vendor_hint or "")
        if isinstance(part, str)
    )
    rules = (
        ("mikrotik_ccr", ("ccr", "ccr2004")),
        ("mikrotik_crs", ("crs", "crs310", "crs328")),
        ("zyxel_ap", ("zyxel", "nwa", "nebula")),
        ("starlink", ("starlink",)),
        ("teltonika", ("teltonika", "rutx", "rutos")),
        ("qnap", ("qnap", "ts-")),
        ("technitium", ("technitium", "dns1", "dns2")),
        ("fibaro", ("fibaro", "hc3")),
        ("raspberry_pi", ("raspberry", "rpi", "pi-")),
        ("docker", ("docker",)),
        ("ubuntu", ("ubuntu", "nuc")),
        ("grafana", ("grafana",)),
        ("prometheus", ("prometheus",)),
        ("loki", ("loki",)),
        ("cloudflare_tunnel", ("cloudflare", "cloudflared", "tunnel")),
        ("plex", ("plex",)),
        ("hdhomerun", ("hdhomerun", "hdhr")),
        ("hue", ("hue", "philips")),
        ("nanoleaf", ("nanoleaf",)),
        ("netatmo", ("netatmo",)),
        ("tapo", ("tapo",)),
        ("samsung_tv", ("samsung", "tizen")),
        ("nuki", ("nuki",)),
    )
    for target_id, tokens in rules:
        if any(tok in blob for tok in tokens):
            return target_id
    return None


def infer_link_type(row: dict[str, Any], target_id: str | None) -> str:
    explicit = row.get("link_type") or row.get("medium")
    if isinstance(explicit, str) and explicit in ("wired", "wireless", "local", "internet"):
        return explicit
    if target_id:
        for target in DISCOVERY_TARGETS:
            if target["id"] == target_id:
                return target["link"]
    iface = row.get("interface") if isinstance(row.get("interface"), str) else ""
    if re.search(r"(?i)wlan|wifi|wireless|ssid", iface):
        return "wireless"
    if re.search(r"(?i)eth|bridge|sfp|ether", iface):
        return "wired"
    return "unknown"


def normalize_dependencies(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise ValueError("invalid_dependencies")
    out: list[str] = []
    for item in value[:32]:
        if not isinstance(item, str) or not _ID.fullmatch(item):
            raise ValueError("invalid_dependency_id")
        if item not in out:
            out.append(item)
    return tuple(out)


def classify_discovery_row(row: dict[str, Any], enrolled: dict | None = None) -> DiscoveredAsset:
    """Classify one observational row. Never grants enrollment or write authority."""
    if not isinstance(row, dict):
        raise ValueError("invalid_discovery_row")
    classification = classify_evidence(row, enrolled=enrolled)
    hostname = row.get("hostname") if isinstance(row.get("hostname"), str) else None
    if hostname is not None and not _HOST.fullmatch(hostname):
        hostname = None
    mac = classification.get("mac")
    vendor = classification.get("vendor_hint")
    target_id = row.get("target_id") if isinstance(row.get("target_id"), str) else None
    if target_id is not None and target_id not in {t["id"] for t in DISCOVERY_TARGETS}:
        target_id = None
    if target_id is None:
        target_id = match_target(hostname, vendor if isinstance(vendor, str) else None)
    link_type = infer_link_type(row, target_id)
    dependencies = normalize_dependencies(row.get("dependencies"))
    identity = classification.get("identity_key")
    if not isinstance(identity, str) or not identity:
        identity = f"unknown:{hostname or 'none'}:{mac or 'none'}"
    status = "enrolled" if classification.get("basis") == "authenticated_inventory" else "observed"
    if classification.get("class") == "unknown" and classification.get("confidence", 0) == 0:
        status = "unknown"
    return DiscoveredAsset(
        identity_key=identity,
        target_id=target_id,
        hostname=hostname,
        mac=mac if isinstance(mac, str) else None,
        link_type=link_type,
        device_class=classification.get("class") or "unknown",
        confidence=float(classification.get("confidence") or 0.0),
        basis=str(classification.get("basis") or "unknown"),
        dependencies=dependencies,
        status=status,
        auto_enroll=False,
        authority="none",
        read_only=True,
    )


def discover_from_observations(
    observations: list[dict[str, Any]] | None,
    *,
    enrollment: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run read-only discovery over provided observations only.

    When observations is None/unavailable, returns explicit unavailable — never zeros.
    """
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "observations_unavailable",
            "assets": [],
            "targets_covered": [],
            "read_only": True,
            "auto_enroll": False,
            "authority": "none",
            "invented_data": False,
            "fabricated": False,
        }
    if not isinstance(observations, list) or len(observations) > 500:
        raise ValueError("invalid_observations")
    enrolled = device_classification_enrollment(enrollment) if enrollment else {}
    assets: list[DiscoveredAsset] = []
    for row in observations:
        try:
            assets.append(classify_discovery_row(row, enrolled=enrolled))
        except (TypeError, ValueError, KeyError):
            # Skip malformed observational rows; do not invent replacements.
            continue
    covered = sorted({a.target_id for a in assets if a.target_id})
    return {
        "status": "observed" if assets else "empty",
        "reason": None if assets else "no_classifiable_rows",
        "assets": [asdict(a) for a in assets],
        "targets_covered": covered,
        "targets_unknown": sorted(
            t["id"] for t in DISCOVERY_TARGETS if t["id"] not in covered
        ),
        "read_only": True,
        "auto_enroll": False,
        "authority": "none",
        # BUG-FR-049: caller-supplied observation rows are not live evidence.
        "invented_data": True,
        "fabricated": False,
        "provenance": "client_supplied_observations",
    }


def persist_discovery_inventory(
    database: str,
    discovery: dict[str, Any],
    *,
    now: float | None = None,
) -> dict[str, Any]:
    if discovery.get("status") == "unavailable":
        return {"stored": 0, "status": "unavailable", "authority": "none"}
    # BUG-FR-049: refuse durable write of invented / client-supplied rows.
    if discovery.get("invented_data") is True:
        return {
            "stored": 0,
            "status": "refused_invented",
            "reason": "client_supplied_observations_not_persisted",
            "authority": "none",
            "invented_data": True,
        }
    now = time.time() if now is None else now
    assets = discovery.get("assets") if isinstance(discovery.get("assets"), list) else []
    stored = 0
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(INVENTORY_SCHEMA)
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            identity = asset.get("identity_key")
            if not isinstance(identity, str) or not identity:
                continue
            deps = asset.get("dependencies") or ()
            db.execute(
                "INSERT OR REPLACE INTO intelligent_discovery_inventory "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    identity,
                    asset.get("target_id"),
                    asset.get("hostname"),
                    asset.get("mac"),
                    asset.get("link_type") or "unknown",
                    asset.get("device_class") or "unknown",
                    float(asset.get("confidence") or 0.0),
                    str(asset.get("basis") or "unknown"),
                    ",".join(deps) if isinstance(deps, (list, tuple)) else "",
                    str(asset.get("status") or "unknown"),
                    now,
                ),
            )
            stored += 1
    return {"stored": stored, "status": "ok", "authority": "none", "read_only": True}


def list_discovery_inventory(database: str) -> dict[str, Any]:
    with closing(sqlite3.connect(database)) as db:
        db.execute(INVENTORY_SCHEMA)
        rows = db.execute(
            "SELECT identity_key,target_id,hostname,mac,link_type,device_class,"
            "confidence,basis,dependencies,status,observed "
            "FROM intelligent_discovery_inventory ORDER BY observed DESC LIMIT 500"
        ).fetchall()
    assets = []
    for row in rows:
        assets.append(
            {
                "identity_key": row[0],
                "target_id": row[1],
                "hostname": row[2],
                "mac": row[3],
                "link_type": row[4],
                "device_class": row[5],
                "confidence": row[6],
                "basis": row[7],
                "dependencies": [p for p in str(row[8] or "").split(",") if p],
                "status": row[9],
                "observed": row[10],
                "auto_enroll": False,
                "authority": "none",
                "read_only": True,
            }
        )
    return {
        "status": "observed" if assets else "empty",
        "assets": assets,
        "read_only": True,
        "authority": "none",
        "invented_data": False,
    }


def ensure_discovery_schema(database: str) -> dict[str, Any]:
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(INVENTORY_SCHEMA)
        present = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='intelligent_discovery_inventory'"
        ).fetchone()
    return {
        "ok": present is not None,
        "table": "intelligent_discovery_inventory",
        "authority": "none",
    }


def smart_home_actuation_blocked(target_id: str | None) -> bool:
    """Locks/heating/cameras/security never auto-act without explicit authorization."""
    return target_id in {
        "nuki",
        "netatmo",
        "hue",
        "philips_hue",
        "nanoleaf",
        "tapo",
        "fibaro",
        "samsung_tv",
        "homebridge",
        "hdhomerun",
    }
