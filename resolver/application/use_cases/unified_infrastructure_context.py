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

    # P2-A: consume typed domain catalog contracts (Asset validation) when projecting devices.
    domain_assets: list[dict[str, Any]] = []
    _catalog = "resolver.domain.contracts.catalog"
    for device in devices[:128]:
        if not isinstance(device, dict):
            continue
        name = str(device.get("name") or device.get("id") or "").strip()
        kind = str(device.get("kind") or device.get("type") or "device").strip() or "device"
        if not name:
            continue
        asset = _call(
            _catalog,
            "new_asset",
            kind=kind,
            name=name,
            site_id=device.get("site_id"),
        )
        if asset is not None and hasattr(asset, "id"):
            domain_assets.append(
                {
                    "id": asset.id,
                    "kind": asset.kind,
                    "name": asset.name,
                    "site_id": asset.site_id,
                    "lifecycle": asset.lifecycle,
                    "schema_version": asset.schema_version,
                    "authority": "none",
                }
            )

    # JI-02/03/07/08 — extend this façade; never fork parallel memory/drift/anomaly stores.
    intelligence = _attach_intelligence_panels(database=database, now=now, claims=claims)

    # P2-A honesty: features_extended lists only panels that actually ran.
    # Helpers live once in domain.contracts.capability (flatten-safe names).
    _cap = "resolver.domain.contracts.capability"
    runs = [
        _call(
            _cap,
            "capability_feature_run",
            "JI-02",
            ran=_call(_cap, "capability_panel_ran", intelligence.get("memory")) is True,
            detail="operational_memory_advanced_snapshot",
        ),
        _call(
            _cap,
            "capability_feature_run",
            "JI-03",
            ran=False,
            detail="continuous_learning.feedback_* not invoked on this path",
        ),
        _call(
            _cap,
            "capability_feature_run",
            "JI-07",
            ran=(
                _call(_cap, "capability_panel_ran", intelligence.get("config_drift")) is True
                and str((intelligence.get("config_drift") or {}).get("status") or "")
                != "unavailable"
            ),
            detail="config_drift_history",
        ),
        _call(
            _cap,
            "capability_feature_run",
            "JI-08",
            ran=_call(_cap, "capability_panel_ran", intelligence.get("anomalies")) is True,
            detail="hidden_problem_snapshot",
        ),
    ]
    runs = [r for r in runs if isinstance(r, dict)]

    payload = {
        "ok": True,
        "feature": "JI-01",
        "sites": site_rows,
        "required_sites": list(required),
        "missing_sites": missing_sites,
        "devices": devices,
        "device_count": len(devices),
        "stale_device_count": stale_count,
        "discovery_assets": assets[:256],
        "domain_assets": domain_assets,
        "catalog": catalog,
        "malachov": malachov,
        "evidence_packs": evidence_packs if isinstance(evidence_packs, dict) else None,
        "intelligence": intelligence,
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
    stamped = _call(_cap, "capability_apply_stamp", payload, runs)
    return stamped if isinstance(stamped, dict) else payload


def _attach_intelligence_panels(
    *,
    database: str | None,
    now: float,
    claims: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compose existing engines into JI-01 — auditor-safe (no new authorities)."""
    memory = None
    drift = None
    anomalies = None
    if database:
        memory = _call(
            "resolver.operational_memory_advanced",
            "operational_memory_advanced_snapshot",
            database,
            now,
        )
        if isinstance(memory, dict):
            claims.append(
                {
                    "kind": "confirmed",
                    "text": "Operational memory panel attached (never authorizes writes).",
                    "source": "operational_memory_advanced",
                }
            )
            provenance_ok = memory.get("authorizes_physical_execution") is not True
            if not provenance_ok:
                memory = {
                    **memory,
                    "authorizes_physical_execution": False,
                    "authority": "none",
                }
        else:
            memory = {
                "status": "unavailable",
                "authority": "none",
                "authorizes_physical_execution": False,
            }

        drift_rows = _call(
            "resolver.config_drift", "config_drift_history", database, None, 0, None
        )
        if isinstance(drift_rows, list):
            drift = {
                "events": drift_rows[:50],
                "count": len(drift_rows),
                "full_config_overwrite": False,
                "authority": "none",
            }
            claims.append(
                {
                    "kind": "confirmed",
                    "text": f"Config drift history rows: {len(drift_rows)} (property-level only).",
                    "source": "config_drift",
                }
            )
        else:
            drift = {"events": [], "count": 0, "status": "unavailable", "authority": "none"}

        anomalies = _call(
            "resolver.hidden_problem_detection", "hidden_problem_snapshot", database, now
        )
        if isinstance(anomalies, dict):
            claims.append(
                {
                    "kind": "confirmed",
                    "text": "Hidden-problem / anomaly panel attached (fabricated=false).",
                    "source": "hidden_problem_detection",
                }
            )
            anomalies = {
                **anomalies,
                "fabricated": False if anomalies.get("fabricated") is not True else True,
                "authority": "none",
            }
        else:
            anomalies = {
                "problems": [],
                "status": "unavailable",
                "fabricated": False,
                "authority": "none",
            }
    else:
        memory = {"status": "unavailable", "authority": "none", "authorizes_physical_execution": False}
        drift = {"events": [], "count": 0, "status": "unavailable", "authority": "none"}
        anomalies = {
            "problems": [],
            "status": "unavailable",
            "fabricated": False,
            "authority": "none",
        }

    # JI-03 honesty: static policy flags ≠ a learning loop run.
    learning = {
        "feature": "JI-03",
        "status": "unavailable",
        "ran": False,
        "unavailable": True,
        "automatic_retraining": False,
        "expands_permissions": False,
        "authorizes_physical_execution": False,
        "secrets_in_memory": False,
        "note": (
            "Learning policy flags only; continuous_learning.feedback_* is not invoked "
            "on this path. Never expands enrollment/fencing/stop gates."
        ),
        "authority": "none",
    }
    claims.append(
        {
            "kind": "hypothesis",
            "text": "Learning policy advertised; outcome recording not run on this façade.",
            "source": "continuous_learning",
        }
    )
    return {
        "memory": memory,  # JI-02
        "learning_policy": learning,  # JI-03
        "config_drift": drift,  # JI-07
        "anomalies": anomalies,  # JI-08
        "parallel_authorities": False,
    }
