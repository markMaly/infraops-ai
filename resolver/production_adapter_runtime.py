"""Production adapter runtime — real collectors + handoff to existing execution.

Not a new recovery engine or phase framework. Collectors call existing modules
(wan_health, mikrotik_router_health, technitium, qnap, plex, zyxel, …). Mutation
handoff uses ``execute_supported_software_adapter`` / production write paths.
Planner recommendations never authorize mutation.
"""
from __future__ import annotations

import time
from typing import Any, Callable

from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from .production_device_adapters import PHYSICAL_RECOVERY_CONTRACTS, physical_recovery_capabilities
from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


TECHNITIUM_PEER_IDENTITY = {
    "dns1": {"address": "192.168.7.36", "label": ".36"},
    "dns2": {"address": "192.168.7.23", "label": ".23"},
}


def parse_routeros_rest_bundle(payload: dict | None) -> dict:
    """Normalize RouterOS REST observation bundles (existing /rest surfaces only)."""
    raw = payload if isinstance(payload, dict) else {}
    identity = None
    system = raw.get("system_identity") or raw.get("identity")
    if isinstance(system, dict):
        identity = system.get("name") or system.get("identity")
    elif isinstance(system, str):
        identity = system
    version = None
    res = raw.get("system_resource") if isinstance(raw.get("system_resource"), dict) else {}
    version = res.get("version") or raw.get("version")
    board = res.get("board-name") or res.get("board_name") or raw.get("board")
    interfaces = raw.get("interfaces") if isinstance(raw.get("interfaces"), list) else []
    routes = raw.get("routes") if isinstance(raw.get("routes"), list) else []
    dhcp = raw.get("dhcp") if isinstance(raw.get("dhcp"), list) else []
    bridges = raw.get("bridges") if isinstance(raw.get("bridges"), list) else []
    vlans = raw.get("vlans") if isinstance(raw.get("vlans"), list) else []
    scripts = raw.get("scripts") or raw.get("scheduled_scripts")
    if not isinstance(scripts, list):
        scripts = []
    scheduler = raw.get("scheduler") if isinstance(raw.get("scheduler"), list) else []
    multi_wan = raw.get("multi_wan") if isinstance(raw.get("multi_wan"), dict) else {}
    return {
        "identity": identity,
        "version": version,
        "board": board,
        "cpu_percent": res.get("cpu-load") or res.get("cpu_load") or raw.get("cpu_percent"),
        "memory_percent": raw.get("memory_percent"),
        "interfaces": interfaces,
        "routes": routes,
        "dhcp": dhcp,
        "bridges": bridges,
        "vlans": vlans,
        "scheduled_scripts": scripts,
        "scheduler": scheduler,
        "multi_wan": multi_wan,
        "firewall_observed": isinstance(raw.get("firewall"), (list, dict)),
        "nat_observed": isinstance(raw.get("nat"), (list, dict)),
        "provenance": "routeros_rest_bundle",
        "authority": "none",
        "automatic_write": False,
    }


def collect_ccr2004(*, transport: Callable | None = None, enrollment: list | None = None, now: float | None = None) -> dict:
    """CCR2004 collection via injectable RouterOS transport (no invented endpoints)."""
    stamp = time.time() if now is None else float(now)
    if transport is None:
        return {
            "adapter_id": "ccr2004",
            "collector": "mikrotik_router_health",
            "status": "Not configured",
            "reason": "routeros_transport_required",
            "accepted_recoveries": ["access_enable"] if "mikrotik" in PHYSICAL_RECOVERY_CONTRACTS else [],
            "default_reboot_forbidden": True,
            "firewall_reset_forbidden": True,
            "authority": "none",
            "automatic_write": False,
            "observed": stamp,
        }
    try:
        raw = transport()
    except Exception as exc:
        return {
            "adapter_id": "ccr2004",
            "status": "Unreachable",
            "reason": type(exc).__name__,
            "authority": "none",
            "automatic_write": False,
            "observed": stamp,
        }
    parsed = parse_routeros_rest_bundle(raw if isinstance(raw, dict) else {})
    from .mikrotik_router_health import diagnose_router_health, mikrotik_router_health_enrollment

    spec = None
    if enrollment:
        try:
            spec = mikrotik_router_health_enrollment(enrollment)[0]
        except ValueError as exc:
            return {
                "adapter_id": "ccr2004",
                "status": "Not configured",
                "reason": str(exc),
                "authority": "none",
                "automatic_write": False,
                "observed": stamp,
            }
    else:
        spec = {
            "device": parsed.get("identity") or "ccr2004",
            "role": "core_router",
            "low_risk_ops": [],
            "physical_acceptance": False,
        }
    diagnosis = diagnose_router_health(spec, {**parsed, **(raw if isinstance(raw, dict) else {})})
    return {
        "adapter_id": "ccr2004",
        "collector": "mikrotik_router_health+routeros_rest",
        "status": "ok" if parsed.get("identity") else "Unknown",
        "readonly": True,
        "parsed": parsed,
        "diagnosis": diagnosis,
        "accepted_recoveries": ["access_enable"],
        "default_reboot_forbidden": True,
        "firewall_reset_forbidden": True,
        "multi_wan_preserved": parsed.get("multi_wan", {}).get("preserved") is not False,
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
        "freshness_seconds": 0,
    }


def collect_wan_paths(*, database: str | None, enrollment: list | None = None, reader=None, now: float | None = None) -> dict:
    """Starlink/Teltonika WAN via existing wan_health collector."""
    stamp = time.time() if now is None else float(now)
    if not database or not enrollment:
        return {
            "adapter_id": "wan",
            "status": "Not configured",
            "reason": "wan_database_or_enrollment_missing",
            "paths": [],
            "authority": "none",
            "automatic_write": False,
            "observed": stamp,
        }
    from .wan_health import wan_collect, wan_snapshot

    kwargs = {"database": database, "enrollment": enrollment, "now": stamp}
    if reader is not None:
        kwargs["reader"] = reader
    wan_collect(**kwargs)
    rows = wan_snapshot(database, now=stamp)
    paths = []
    for row in rows:
        pid = row.get("id") or ""
        family = None
        low = str(pid).lower()
        if "starlink" in low:
            family = "starlink"
        elif "teltonika" in low:
            family = "teltonika"
        status = row.get("status")
        healthy = status == "healthy"
        paths.append(
            {
                "id": pid,
                "family": family,
                "status": status,
                "observed": row.get("observed") or stamp,
                "management_ok": healthy,
                "reachability_ok": healthy and row.get("reachable_probes", 0) >= 1,
                "dns_success": row.get("dns_success"),
                "reachable_probes": row.get("reachable_probes"),
                "fresh_probes": row.get("fresh_probes"),
                "consecutive_observations": row.get("consecutive_observations"),
                "dish_api_forbidden": True,
                "factory_reset_forbidden": True,
                "provenance": "wan_health",
            }
        )
    return {
        "adapter_id": "wan",
        "collector": "wan_health",
        "status": "ok" if paths else "Unknown",
        "paths": paths,
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def collect_technitium_peer(
    *,
    peer: str,
    probe: Callable | None = None,
    expected_record: dict | None = None,
    topology_generation: int | None = None,
    now: float | None = None,
) -> dict:
    """Independent Technitium peer evidence with identity/address/timestamp binding."""
    stamp = time.time() if now is None else float(now)
    meta = TECHNITIUM_PEER_IDENTITY.get(peer)
    if meta is None:
        return {
            "peer": peer,
            "status": "Unsupported",
            "reason": "technitium_peer_invalid",
            "authority": "none",
        }
    expected = expected_record if isinstance(expected_record, dict) else {}
    if probe is None:
        return {
            "peer": peer,
            "identity": meta["label"],
            "address": meta["address"],
            "status": "Not configured",
            "reason": "independent_probe_required",
            "udp_ok": None,
            "tcp_ok": None,
            "peer_healthy": None,
            "observed": stamp,
            "topology_generation": topology_generation,
            "authority": "none",
        }
    try:
        raw = probe(peer)
    except Exception as exc:
        return {
            "peer": peer,
            "identity": meta["label"],
            "address": meta["address"],
            "status": "Unreachable",
            "reason": type(exc).__name__,
            "udp_ok": False,
            "tcp_ok": False,
            "peer_healthy": False,
            "observed": stamp,
            "topology_generation": topology_generation,
            "authority": "none",
        }
    if not isinstance(raw, dict):
        return {
            "peer": peer,
            "identity": meta["label"],
            "address": meta["address"],
            "status": "Unknown",
            "reason": "probe_payload_invalid",
            "observed": stamp,
            "authority": "none",
        }
    udp_ok = raw.get("udp_ok") is True
    tcp_ok = raw.get("tcp_ok") is True
    address = raw.get("address") or meta["address"]
    expected_a = expected.get("expected_a") or raw.get("expected_a")
    name = expected.get("name") or raw.get("name")
    return {
        "peer": peer,
        "identity": meta["label"],
        "address": address,
        "udp_ok": udp_ok,
        "tcp_ok": tcp_ok,
        "peer_healthy": udp_ok and tcp_ok and raw.get("peer_healthy") is not False,
        "expected_record": name,
        "expected_a": expected_a,
        "observed": stamp if raw.get("observed") is None else raw.get("observed"),
        "topology_generation": topology_generation if raw.get("topology_generation") is None else raw.get("topology_generation"),
        "provenance": "independent_dns_probe",
        "zone_wipe_forbidden": True,
        "status": "ok" if udp_ok and tcp_ok else "Degraded",
        "authority": "none",
        "automatic_write": False,
    }


def collect_zyxel(*, database: str | None = None, now: float | None = None) -> dict:
    stamp = time.time() if now is None else float(now)
    if not database:
        return {
            "adapter_id": "zyxel",
            "status": "Not configured",
            "reason": "zyxel_database_required",
            "poe_via_mikrotik_only": True,
            "direct_ap_write": False,
            "authority": "none",
            "automatic_write": False,
        }
    from .zyxel_wifi import zyxel_wifi_snapshot

    snap = zyxel_wifi_snapshot(database, now=stamp)
    sites = snap.get("sites") if isinstance(snap, dict) else []
    return {
        "adapter_id": "zyxel",
        "asset": "NWA210AX",
        "collector": "zyxel_wifi",
        "sites": sites if isinstance(sites, list) else [],
        "site_ok": bool(sites),
        "status": "ok" if sites else "Unknown",
        "poe_via_mikrotik_only": True,
        "direct_ap_write": False,
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def collect_qnap(*, session: dict | None = None, storage: dict | None = None, now: float | None = None) -> dict:
    stamp = time.time() if now is None else float(now)
    from .qnap_session import session_contract

    if not isinstance(session, dict):
        return {
            "adapter_id": "qnap",
            "status": "Not configured",
            "reason": "qnap_session_required",
            "destructive_storage_forbidden": True,
            "authority": "none",
            "automatic_write": False,
        }
    try:
        kwargs = {
            k: session[k]
            for k in ("session_id", "issued_at", "renewed_at", "last_activity_at", "transport")
            if k in session
        }
        kwargs["now"] = stamp
        live = session_contract(**kwargs)
    except (TypeError, ValueError) as exc:
        return {
            "adapter_id": "qnap",
            "status": "Auth failed",
            "reason": str(exc),
            "destructive_storage_forbidden": True,
            "authority": "none",
            "automatic_write": False,
        }
    storage = storage if isinstance(storage, dict) else {}
    return {
        "adapter_id": "qnap",
        "asset": "TS-673A",
        "collector": "qnap_session",
        "session": live,
        "session_ok": live.get("alive") is True,
        "storage": storage,
        "destructive_storage_forbidden": True,
        "status": "ok" if live.get("alive") is True else "Auth failed",
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def collect_plex(*, observation: dict | None = None, qnap_ok: bool | None = None, now: float | None = None) -> dict:
    stamp = time.time() if now is None else float(now)
    obs = observation if isinstance(observation, dict) else {}
    if not obs:
        return {
            "adapter_id": "plex",
            "status": "Not configured",
            "depends_on": "qnap",
            "qnap_first": True,
            "db_wipe_forbidden": True,
            "authority": "none",
            "automatic_write": False,
        }
    if qnap_ok is not True:
        return {
            "adapter_id": "plex",
            "status": "Blocked",
            "reason": "qnap_dependency_unproven",
            "depends_on": "qnap",
            "qnap_first": True,
            "db_wipe_forbidden": True,
            "authority": "none",
            "automatic_write": False,
        }
    gpu = obs.get("gpu") or obs.get("nvidia_t1000")
    return {
        "adapter_id": "plex",
        "collector": "plex_media/qnap_plex_helper",
        "machine_identifier": obs.get("machine_identifier"),
        "library_ok": obs.get("library_ok"),
        "gpu": gpu,
        "nvidia_t1000_discovered": bool(gpu == "NVIDIA T1000" or obs.get("nvidia_t1000")),
        "db_wipe_forbidden": True,
        "qnap_first": True,
        "status": "ok" if obs.get("machine_identifier") else "Unknown",
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def collect_raspberry_pi(*, database: str | None = None, now: float | None = None) -> dict:
    stamp = time.time() if now is None else float(now)
    if not database:
        return {
            "adapter_id": "raspberry_pi",
            "status": "Not configured",
            "authority": "none",
            "automatic_write": False,
        }
    from .raspberry_pi_fleet import raspberry_pi_snapshot

    snap = raspberry_pi_snapshot(database, now=stamp)
    devices = snap.get("devices") if isinstance(snap, dict) else []
    return {
        "adapter_id": "raspberry_pi",
        "collector": "raspberry_pi_fleet",
        "devices": devices if isinstance(devices, list) else [],
        "status": "ok" if devices else "Unknown",
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def collect_cloudflare(*, observation: dict | None = None, now: float | None = None) -> dict:
    stamp = time.time() if now is None else float(now)
    obs = observation if isinstance(observation, dict) else {}
    if not obs:
        return {
            "adapter_id": "cloudflare_tunnel",
            "status": "Not configured",
            "authority": "none",
            "automatic_write": False,
        }
    return {
        "adapter_id": "cloudflare_tunnel",
        "collector": "cloudflare_auto",
        "tunnel_ok": obs.get("status") == "healthy" or obs.get("tunnel_ok") is True,
        "status": "ok" if obs.get("status") == "healthy" or obs.get("tunnel_ok") is True else "Degraded",
        "observation": obs,
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def collect_fibaro(*, database: str | None = None, now: float | None = None) -> dict:
    stamp = time.time() if now is None else float(now)
    if not database:
        return {
            "adapter_id": "fibaro",
            "status": "Not configured",
            "noncritical": True,
            "authority": "none",
            "automatic_write": False,
        }
    from .fibaro_health import fibaro_health_snapshot

    snap = fibaro_health_snapshot(database, now=stamp)
    return {
        "adapter_id": "fibaro",
        "collector": "fibaro_health",
        "snapshot": snap,
        "controller_ok": bool(snap),
        "noncritical": True,
        "unsafe_actuator_ops": False,
        "status": "ok" if snap else "Unknown",
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def collect_malachov(*, database: str | None = None, now: float | None = None) -> dict:
    stamp = time.time() if now is None else float(now)
    if not database:
        return {
            "adapter_id": "malachov",
            "status": "Not configured",
            "observe_only": True,
            "writes_disabled": True,
            "authority": "none",
            "automatic_write": False,
        }
    from .malachov_integration import malachov_snapshot

    snap = malachov_snapshot(database, now=stamp)
    return {
        "adapter_id": "malachov",
        "collector": "malachov_integration",
        "snapshot": snap,
        "observe_only": True,
        "writes_disabled": True,
        "status": "ok" if snap else "Unknown",
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def collect_grafana_prometheus(*, probes: dict | None = None, now: float | None = None) -> dict:
    stamp = time.time() if now is None else float(now)
    probes = probes if isinstance(probes, dict) else {}
    if not probes:
        return {
            "adapter_id": "grafana_prometheus",
            "status": "Not configured",
            "authority": "none",
            "automatic_write": False,
        }
    return {
        "adapter_id": "grafana_prometheus",
        "collector": "application_health/independent_watchdog",
        "prometheus_up": probes.get("prometheus_up"),
        "grafana_up": probes.get("grafana_up"),
        "collectors": probes.get("collectors") if isinstance(probes.get("collectors"), list) else [],
        "freshness_ok": probes.get("freshness_ok"),
        "status": "ok" if probes.get("prometheus_up") is True else "Degraded",
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def run_real_adapter_collection(adapter_id: str, context: dict | None = None) -> dict:
    """Dispatch to real collectors — never invent endpoints."""
    ctx = context if isinstance(context, dict) else {}
    now = ctx.get("now")
    if adapter_id == "ccr2004" or adapter_id == "mikrotik":
        return collect_ccr2004(transport=ctx.get("transport"), enrollment=ctx.get("enrollment"), now=now)
    if adapter_id in ("starlink", "teltonika", "wan"):
        wan = collect_wan_paths(
            database=ctx.get("database"),
            enrollment=ctx.get("enrollment"),
            reader=ctx.get("reader"),
            now=now,
        )
        if adapter_id in ("starlink", "teltonika"):
            paths = [p for p in wan.get("paths", []) if p.get("family") == adapter_id]
            return {**wan, "adapter_id": adapter_id, "paths": paths, "family": adapter_id}
        return wan
    if adapter_id == "technitium":
        peer = ctx.get("peer") or "dns1"
        return collect_technitium_peer(
            peer=peer,
            probe=ctx.get("probe"),
            expected_record=ctx.get("expected_record"),
            topology_generation=ctx.get("topology_generation"),
            now=now,
        )
    if adapter_id == "zyxel":
        return collect_zyxel(database=ctx.get("database"), now=now)
    if adapter_id == "qnap":
        return collect_qnap(session=ctx.get("session"), storage=ctx.get("storage"), now=now)
    if adapter_id == "plex":
        return collect_plex(observation=ctx.get("observation"), qnap_ok=ctx.get("qnap_ok"), now=now)
    if adapter_id == "raspberry_pi":
        return collect_raspberry_pi(database=ctx.get("database"), now=now)
    if adapter_id == "cloudflare_tunnel":
        return collect_cloudflare(observation=ctx.get("observation"), now=now)
    if adapter_id == "fibaro":
        return collect_fibaro(database=ctx.get("database"), now=now)
    if adapter_id == "malachov":
        return collect_malachov(database=ctx.get("database"), now=now)
    if adapter_id == "grafana_prometheus":
        return collect_grafana_prometheus(probes=ctx.get("probes"), now=now)
    if adapter_id in ("crs_priority", "homebridge"):
        # Prefer real upstream collectors when provided; otherwise Unknown (not fake ok).
        if callable(ctx.get("transport")):
            try:
                payload = ctx["transport"]()
            except Exception as exc:
                return {
                    "adapter_id": adapter_id,
                    "status": "Unreachable",
                    "reason": type(exc).__name__,
                    "authority": "none",
                    "automatic_write": False,
                }
            return {
                "adapter_id": adapter_id,
                "status": "ok" if isinstance(payload, dict) and payload else "Unknown",
                "payload": payload,
                "authority": "none",
                "automatic_write": False,
                "homekit_pairing_reset_forbidden": adapter_id == "homebridge",
            }
        return {
            "adapter_id": adapter_id,
            "status": "Not configured",
            "reason": "collector_transport_required",
            "authority": "none",
            "automatic_write": False,
            "homekit_pairing_reset_forbidden": adapter_id == "homebridge",
        }
    return {
        "adapter_id": adapter_id,
        "status": "Unsupported",
        "authority": "none",
        "automatic_write": False,
    }


def continuous_worker_drive_accepted_recovery(
    *,
    plan: dict,
    adapter_id: str,
    transport,
    dispatch: str,
    fence_token: int,
    fence_database: str,
    ledger_database: str,
    incident: str,
    generation: int,
    expected_owner: str,
    enrollment_database: str,
    device_id: str,
    release_commit_sha: str,
    independent_verifier: Callable,
    test_stop_probe: Callable[[], bool] | None = None,
    rollback_on_failure: bool = True,
) -> dict:
    """Hand planner recommendation to existing Mode 1 execution engine.

    The planner/plan must not authorize mutation. This function never sets
    authorize_mutation on the plan; enrollment/fence/claim live in the engine.
    """
    if not isinstance(plan, dict):
        return {"status": "blocked", "reason": "plan_required", "authorize_mutation": False}
    if plan.get("authorize_mutation") is True:
        return {
            "status": "blocked",
            "reason": "planner_mutation_authority_forbidden",
            "authorize_mutation": False,
            "production_registries_empty": True,
        }
    from .phase24_runtime_integration import execute_supported_software_adapter

    result = execute_supported_software_adapter(
        adapter_id=adapter_id,
        transport=transport,
        dispatch=dispatch,
        fence_token=fence_token,
        fence_database=fence_database,
        ledger_database=ledger_database,
        incident=incident,
        generation=generation,
        expected_owner=expected_owner,
        enrollment_database=enrollment_database,
        device_id=device_id,
        release_commit_sha=release_commit_sha,
        independent_verifier=independent_verifier,
        test_stop_probe=test_stop_probe,
        rollback_on_failure=rollback_on_failure,
    )
    return {
        **result,
        "planner_authorize_mutation": False,
        "handoff": "execute_supported_software_adapter",
        "physical_capabilities": physical_recovery_capabilities(),
        "production_registries_empty": (
            PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}
        ),
    }
