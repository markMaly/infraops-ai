"""JI-01 — Unified Infrastructure Context (provenance + freshness).

Composes Bernolákovo + Malachov site identity with discovery/catalog evidence.
Never invents devices or zeros. Authority always none.
"""
from __future__ import annotations

import time
from typing import Any


JI_CONTRACT = "ux19_ji_shared_v1"
FRESH_SECONDS = 1800


def _call(module: str, name: str, *args, **kwargs):
    fn = globals().get(name)
    if not callable(fn):
        try:
            import importlib

            fn = getattr(importlib.import_module(module), name)
        except Exception:
            return None
    try:
        return fn(*args, **kwargs)
    except Exception:
        return None


def _freshness(observed_at: float | None, *, now: float) -> dict[str, Any]:
    if type(observed_at) not in (int, float):
        return {"freshness": "unknown", "freshness_seconds": None, "stale": None}
    age = float(now) - float(observed_at)
    stale = age > FRESH_SECONDS or age < -5
    return {
        "freshness": "stale" if stale else "fresh",
        "freshness_seconds": age,
        "stale": stale,
    }


def _site_required_ids() -> tuple[str, str]:
    return ("bernolakovo", "malachov")


def unified_infrastructure_context(
    *,
    database: str | None = None,
    sites: dict[str, Any] | list | None = None,
    discovery_inventory: list | dict | None = None,
    catalog: dict[str, Any] | None = None,
    malachov: dict[str, Any] | None = None,
    evidence_packs: dict[str, Any] | None = None,
    incidents: list | None = None,
    now: float | None = None,
    allow_caller_sites: bool = False,
) -> dict[str, Any]:
    """Return a single context document UI / JI consumers can trust.

    Prefer server snapshots when ``database`` is set. Caller-supplied site
    payloads are hypothesis-only unless ``allow_caller_sites`` (tests).
    """
    now = time.time() if now is None else float(now)
    claims: list[dict[str, Any]] = []
    devices: list[dict[str, Any]] = []
    provenance = {
        "sites": "unavailable",
        "discovery": "unavailable",
        "catalog": "unavailable",
        "malachov": "unavailable",
        "evidence_packs": "unavailable",
    }

    # Sites — Bernolákovo + Malachov required identities.
    site_snap = None
    if database:
        site_snap = _call("resolver.site_architecture", "site_architecture_snapshot", database, now)
        if isinstance(site_snap, dict):
            sites = site_snap
            provenance["sites"] = "site_architecture_snapshot"
            claims.append(
                {
                    "kind": "confirmed",
                    "text": "Site architecture loaded from site_architecture_snapshot.",
                    "source": "site_architecture",
                }
            )
    elif sites is not None and not allow_caller_sites:
        claims.append(
            {
                "kind": "hypothesis",
                "text": "Caller-supplied sites are untrusted until loaded from site_architecture_snapshot.",
                "source": "sites",
            }
        )
        sites = None

    site_rows: list[dict[str, Any]] = []
    if isinstance(sites, dict):
        raw_sites = sites.get("sites") if isinstance(sites.get("sites"), list) else []
        site_rows = [s for s in raw_sites if isinstance(s, dict)]
    elif isinstance(sites, list):
        site_rows = [s for s in sites if isinstance(s, dict)]

    present_ids = {str(s.get("site_id") or "") for s in site_rows}
    required = _site_required_ids()
    missing_sites = [sid for sid in required if sid not in present_ids]
    if missing_sites:
        claims.append(
            {
                "kind": "unknown",
                "text": f"Required site identities missing or unavailable: {', '.join(missing_sites)}.",
                "source": "sites",
            }
        )
    else:
        claims.append(
            {
                "kind": "confirmed" if provenance["sites"] != "unavailable" else "hypothesis",
                "text": "Bernolákovo and Malachov site identities are present.",
                "source": "sites",
            }
        )

    for site in site_rows:
        observed = site.get("observed")
        fresh = _freshness(observed if type(observed) in (int, float) else None, now=now)
        status = site.get("status")
        if fresh["stale"] is True:
            status = "stale"
        site_devices = site.get("resources") if isinstance(site.get("resources"), list) else []
        for res in site_devices:
            if not isinstance(res, dict):
                continue
            devices.append(
                {
                    "global_id": res.get("global_id"),
                    "site_id": site.get("site_id"),
                    "resource_kind": res.get("resource_kind"),
                    "resource_id": res.get("resource_id"),
                    "address": res.get("address"),
                    "provenance": provenance["sites"],
                    **fresh,
                    "authority": "none",
                }
            )
        site["freshness"] = fresh["freshness"]
        site["freshness_seconds"] = fresh["freshness_seconds"]
        if status:
            site["status"] = status

    # Discovery inventory (observation-fed; never invent).
    if discovery_inventory is None and database:
        discovery_inventory = _call(
            "resolver.intelligent_discovery", "list_discovery_inventory", database
        )
        if discovery_inventory is not None:
            provenance["discovery"] = "list_discovery_inventory"
    assets: list[dict[str, Any]] = []
    if isinstance(discovery_inventory, dict):
        raw = discovery_inventory.get("assets") or discovery_inventory.get("inventory") or []
        if isinstance(raw, list):
            assets = [a for a in raw if isinstance(a, dict)]
        if discovery_inventory.get("status") == "unavailable":
            claims.append(
                {
                    "kind": "unknown",
                    "text": "Discovery inventory unavailable — not treated as empty fleet.",
                    "source": "discovery",
                }
            )
        elif provenance["discovery"] != "unavailable":
            claims.append(
                {
                    "kind": "confirmed",
                    "text": f"Discovery inventory rows: {len(assets)}.",
                    "source": "discovery",
                }
            )
    elif isinstance(discovery_inventory, list):
        assets = [a for a in discovery_inventory if isinstance(a, dict)]
        if provenance["discovery"] != "unavailable":
            claims.append(
                {
                    "kind": "confirmed",
                    "text": f"Discovery inventory rows: {len(assets)}.",
                    "source": "discovery",
                }
            )

    for asset in assets[:256]:
        observed = asset.get("observed_at") or asset.get("observed") or asset.get("updated")
        fresh = _freshness(observed if type(observed) in (int, float) else None, now=now)
        devices.append(
            {
                "identity_key": asset.get("identity_key") or asset.get("id"),
                "target_id": asset.get("target_id") or asset.get("family"),
                "hostname": asset.get("hostname"),
                "site_id": asset.get("site_id"),
                "status": asset.get("status") or "observed",
                "provenance": provenance["discovery"],
                **fresh,
                "authority": "none",
                "invented_data": asset.get("invented_data") is True,
            }
        )

    # Catalog — unknown capabilities stay unsupported, never healthy.
    if catalog is None:
        catalog = _call("resolver.architecture.device_catalog", "catalog_snapshot")
        if isinstance(catalog, dict):
            provenance["catalog"] = "device_catalog.catalog_snapshot"
            claims.append(
                {
                    "kind": "confirmed",
                    "text": "Device capability catalog loaded (unsupported ≠ healthy).",
                    "source": "catalog",
                }
            )
    elif not isinstance(catalog, dict):
        catalog = None

    # Malachov secondary site projection.
    if malachov is None and database:
        malachov = _call("resolver.malachov_integration", "malachov_snapshot", database, now)
        if isinstance(malachov, dict):
            provenance["malachov"] = "malachov_snapshot"
            claims.append(
                {
                    "kind": "confirmed",
                    "text": "Malachov site projection loaded.",
                    "source": "malachov",
                }
            )
    elif malachov is not None and not isinstance(malachov, dict):
        malachov = None

    # Shared UX-19 evidence packs — consume, never fork.
    if evidence_packs is None and isinstance(incidents, list):
        evidence_packs = _call(
            "resolver.incident_evidence_pack",
            "build_incident_evidence_packs",
            incidents,
            now=now,
        )
    if isinstance(evidence_packs, dict) and evidence_packs.get("contract") == JI_CONTRACT:
        provenance["evidence_packs"] = "ux19_ji_shared_v1"
        claims.append(
            {
                "kind": "confirmed",
                "text": f"Shared incident evidence packs attached ({evidence_packs.get('count', 0)}).",
                "source": "incident_evidence_pack",
            }
        )
    elif evidence_packs is not None:
        claims.append(
            {
                "kind": "hypothesis",
                "text": "Evidence packs present but contract mismatch or incomplete.",
                "source": "incident_evidence_pack",
            }
        )

    stale_count = sum(1 for d in devices if d.get("stale") is True)
    unknown_cap = 0
    if isinstance(catalog, dict):
        for row in catalog.get("devices") or []:
            if isinstance(row, dict) and row.get("status") in (
                "unsupported",
                "unverified",
                "not_deployed",
            ):
                unknown_cap += 1

    return {
        "ok": True,
        "feature": "JI-01",
        "sites": site_rows,
        "required_sites": list(required),
        "missing_sites": missing_sites,
        "devices": devices,
        "device_count": len(devices),
        "stale_device_count": stale_count,
        "discovery_assets": assets[:256],
        "catalog": catalog,
        "malachov": malachov,
        "evidence_packs": evidence_packs if isinstance(evidence_packs, dict) else None,
        "claims": claims,
        "provenance": provenance,
        "unknown_capability_count": unknown_cap,
        "grafana_unavailable_means_healthy": False,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "parallel_db": False,
        "ji_contract": JI_CONTRACT,
        "observed_at": now,
    }
