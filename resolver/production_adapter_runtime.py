"""Production adapter runtime — real collectors + handoff to existing execution.

Not a new recovery engine or phase framework. Collectors call existing modules
(wan_health, mikrotik_router_health, technitium, qnap, plex, zyxel, …). Mutation
handoff uses ``execute_supported_software_adapter`` / production write paths.
Planner recommendations never authorize mutation.

INT-004: Ubuntu NUC is distinct from Raspberry Pi; Docker/Loki/systemd have
read-only collectors; every dispatch stamps honesty_class.
"""
from __future__ import annotations

import time
from typing import Any, Callable

from .adapter_honesty import TRUSTED_LIVE_PROVENANCE, annotate_honesty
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
        "provenance": "bound",
    }


def collect_wan_paths(
    *,
    database: str | None,
    enrollment: list | None = None,
    reader=None,
    management_reader=None,
    now: float | None = None,
) -> dict:
    """Starlink/Teltonika WAN via existing wan_health collector.

    Family comes only from enrollment ``family`` (PR31) — never id substring.
    Management connectivity uses a distinct probe when enrolled.
    """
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
    from .wan_health import wan_collect, wan_enrollment, wan_snapshot

    try:
        specs = wan_enrollment(enrollment)
    except ValueError as exc:
        return {
            "adapter_id": "wan",
            "status": "Not configured",
            "reason": str(exc),
            "paths": [],
            "authority": "none",
            "automatic_write": False,
            "observed": stamp,
        }
    kwargs = {"database": database, "enrollment": enrollment, "now": stamp}
    if reader is not None:
        kwargs["reader"] = reader
    wan_collect(**kwargs)
    rows = wan_snapshot(database, now=stamp)
    paths = []
    for row in rows:
        pid = row.get("id") or ""
        spec = specs.get(pid) or {}
        # PR31-AUD-002: trusted family from enrollment only.
        family = spec.get("family")
        status = row.get("status")
        reachability_ok = status == "healthy" and row.get("reachable_probes", 0) >= 1
        management_ok = False
        management_source = None
        mgmt_probe = spec.get("management_probe")
        if mgmt_probe and callable(management_reader):
            try:
                value, observed = management_reader(mgmt_probe, stamp)
                management_ok = value == 1 and isinstance(observed, (int, float))
                management_source = "independent_probe"
            except Exception:
                management_ok = False
                management_source = "independent_probe"
        elif mgmt_probe:
            management_source = "not_probed"
        paths.append(
            {
                "id": pid,
                "family": family,
                "status": status,
                "observed": row.get("observed") or stamp,
                "management_ok": management_ok,
                "management_source": management_source,
                "reachability_ok": reachability_ok,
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
        "provenance": "database",
    }


def collect_technitium_peer(
    *,
    peer: str,
    probe: Callable | None = None,
    expected_record: dict | None = None,
    topology_generation: int | None = None,
    now: float | None = None,
) -> dict:
    """Validate observed DNS evidence without manufacturing missing fields."""
    import math

    meta = TECHNITIUM_PEER_IDENTITY.get(peer)
    base = {"peer": peer, "authority": "none", "automatic_write": False,
            "peer_healthy": False, "zone_wipe_forbidden": True}
    if meta is None:
        return {**base, "status": "Unsupported", "reason": "technitium_peer_invalid"}
    if not callable(probe):
        # Read-only direct checks of the explicitly configured canary. The
        # address is the queried endpoint, not authenticated device identity.
        # This path deliberately does not produce mutation admission evidence.
        import ipaddress
        from .dns_live_probe import dns_direct_query_evidence

        expected = expected_record if isinstance(expected_record, dict) else {}
        name = expected.get("name")
        answer = expected.get("expected_a")
        if not isinstance(name, str) or not name or not isinstance(answer, str):
            return {**base, "status": "Not configured", "reason": "independent_probe_required"}
        try:
            ipaddress.IPv4Address(answer)
            target = {"address": meta["address"], "name": name, "expected_a": answer}
            observations = {}
            for protocol in ("udp", "tcp"):
                try:
                    observations[protocol] = dns_direct_query_evidence(target, protocol)
                except Exception as exc:
                    observations[protocol] = {"ok": False, "error": type(exc).__name__}
            finished = time.time()
            healthy = all(
                row.get("ok") is True
                and type(row.get("observed")) in (int, float)
                and math.isfinite(row["observed"])
                and 0 <= finished - row["observed"] <= 15
                for row in observations.values()
            )
            return {**base, "status": "Observed healthy" if healthy else "Degraded",
                    "functional_dns_healthy": healthy,
                    "udp_ok": observations["udp"].get("ok") is True,
                    "tcp_ok": observations["tcp"].get("ok") is True,
                    "queried_address": meta["address"], "transport_evidence": observations,
                    "reason": "device_identity_and_topology_not_authenticated",
                    "provenance": "direct_dns_read_only"}
        except (ValueError, TypeError):
            return {**base, "status": "Unknown", "reason": "invalid_dns_canary"}

    try:
        raw = probe(peer)
    except Exception as exc:
        return {**base, "status": "Unreachable", "reason": type(exc).__name__}
    if not isinstance(raw, dict):
        return {**base, "status": "Unknown", "reason": "probe_payload_invalid"}

    stamp = time.time() if now is None else now
    expected = expected_record if isinstance(expected_record, dict) else {}
    observed = raw.get("observed")
    generation = raw.get("topology_generation")
    name = raw.get("name")
    answer = raw.get("observed_a", raw.get("answer_a"))
    expected_name = expected.get("name")
    expected_a = expected.get("expected_a")
    result = {
        **base,
        "identity": raw.get("identity"),
        "address": raw.get("address"),
        "udp_ok": raw.get("udp_ok") is True,
        "tcp_ok": raw.get("tcp_ok") is True,
        "expected_record": expected_name,
        "expected_a": expected_a,
        "observed_record": name,
        "observed_a": answer,
        "observed": observed,
        "topology_generation": generation,
        "verifier_id": raw.get("verifier_id"),
        "record_match": False,
        "status": "Degraded",
    }
    reason = None
    if "expected_a" in raw and answer is None:
        reason = "dns_expected_echoed_as_observed"
    elif not result["udp_ok"] or not result["tcp_ok"] or raw.get("peer_healthy") is not True:
        reason = "dns_transport_unhealthy"
    elif raw.get("identity") != meta["label"] or raw.get("address") != meta["address"]:
        reason = "dns_peer_identity_mismatch"
    elif (type(stamp) not in (int, float) or not math.isfinite(stamp)
          or type(observed) not in (int, float) or not math.isfinite(observed)
          or not 0 <= stamp - observed <= 15):
        reason = "dns_observation_stale_or_missing"
    elif (type(topology_generation) is not int or topology_generation < 1
          or type(generation) is not int or generation != topology_generation):
        reason = "dns_topology_generation_mismatch"
    elif not isinstance(raw.get("verifier_id"), str) or not raw["verifier_id"].strip():
        reason = "dns_verifier_identity_required"
    elif (not isinstance(expected_name, str) or not expected_name
          or not isinstance(expected_a, str) or not expected_a):
        reason = "dns_expected_record_required"
    elif (name != expected_name or answer != expected_a
          or raw.get("udp_answer_a") != expected_a
          or raw.get("tcp_answer_a") != expected_a):
        reason = "dns_record_mismatch"
    if reason:
        return {**result, "reason": reason}
    return {**result, "peer_healthy": True, "record_match": True,
            "status": "ok", "provenance": "independent_dns_probe"}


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
        "provenance": "database",
    }


def collect_qnap(
    *,
    session: dict | None = None,
    storage: dict | None = None,
    auth_probe: Callable | None = None,
    profile: dict | None = None,
    now: float | None = None,
) -> dict:
    """QNAP collector — real auth probe when provided (PR31-AUD-005)."""
    stamp = time.time() if now is None else float(now)
    from .qnap_session import redact_credentials, session_contract

    # Prefer live authentication via existing qnap_probe-compatible callable.
    if callable(auth_probe):
        if not isinstance(profile, dict):
            return {
                "adapter_id": "qnap",
                "status": "Not configured",
                "reason": "qnap_auth_profile_required",
                "destructive_storage_forbidden": True,
                "authority": "none",
                "automatic_write": False,
            }
        try:
            ok = auth_probe(profile)
        except Exception as exc:
            return {
                "adapter_id": "qnap",
                "status": "Auth failed",
                "reason": type(exc).__name__,
                "destructive_storage_forbidden": True,
                "authority": "none",
                "automatic_write": False,
            }
        return {
            "adapter_id": "qnap",
            "asset": "TS-673A",
            "collector": "qnap_probe/authLogin",
            "auth_ok": ok is True,
            "session_ok": ok is True,
            "profile_redacted": redact_credentials(
                {k: v for k, v in profile.items() if k != "password"}
            ),
            "storage": storage if isinstance(storage, dict) else {},
            "destructive_storage_forbidden": True,
            "status": "ok" if ok is True else "Auth failed",
            "authority": "none",
            "automatic_write": False,
            "observed": stamp,
            "provenance": "bound",
        }

    if not isinstance(session, dict):
        return {
            "adapter_id": "qnap",
            "status": "Not configured",
            "reason": "qnap_session_or_auth_probe_required",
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
        "provenance": "injected",
    }


def collect_homebridge(*, enrollment: dict | None = None, http_get: Callable | None = None, now: float | None = None) -> dict:
    """Homebridge collector from trusted enrollment health_url only (no invented paths)."""
    stamp = time.time() if now is None else float(now)
    if not isinstance(enrollment, dict):
        return {
            "adapter_id": "homebridge",
            "status": "Not configured",
            "reason": "homebridge_enrollment_required",
            "homekit_pairing_reset_forbidden": True,
            "authority": "none",
            "automatic_write": False,
        }
    health_url = enrollment.get("health_url")
    if not isinstance(health_url, str) or not health_url.startswith("http"):
        return {
            "adapter_id": "homebridge",
            "status": "Not configured",
            "reason": "homebridge_health_url_required",
            "homekit_pairing_reset_forbidden": True,
            "authority": "none",
            "automatic_write": False,
        }
    # Only allow URLs explicitly enrolled — never synthesize /api paths.
    if not callable(http_get):
        return {
            "adapter_id": "homebridge",
            "status": "Not configured",
            "reason": "homebridge_http_transport_required",
            "enrolled_health_url": health_url,
            "homekit_pairing_reset_forbidden": True,
            "authority": "none",
            "automatic_write": False,
        }
    try:
        payload = http_get(health_url)
    except Exception as exc:
        return {
            "adapter_id": "homebridge",
            "status": "Unreachable",
            "reason": type(exc).__name__,
            "homekit_pairing_reset_forbidden": True,
            "authority": "none",
            "automatic_write": False,
            "observed": stamp,
        }
    if not isinstance(payload, dict):
        return {
            "adapter_id": "homebridge",
            "status": "Unknown",
            "reason": "homebridge_payload_invalid",
            "homekit_pairing_reset_forbidden": True,
            "authority": "none",
            "automatic_write": False,
        }
    return {
        "adapter_id": "homebridge",
        "collector": "enrolled_homebridge_health",
        "bridge_ok": payload.get("bridge_ok") is True or payload.get("status") == "ok",
        "child_bridges": payload.get("child_bridges") if isinstance(payload.get("child_bridges"), list) else [],
        "plugins_failed": payload.get("plugins_failed") if isinstance(payload.get("plugins_failed"), list) else [],
        "noncritical": True,
        "homekit_pairing_reset_forbidden": True,
        "status": "ok" if payload.get("bridge_ok") is True or payload.get("status") == "ok" else "Degraded",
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
        "provenance": "database",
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


# Non-Fibaro smart-home families: explicit observe stubs (R6). No live collectors.
SMART_HOME_OBSERVE_STUB_IDS = frozenset(
    {
        "hue",
        "philips_hue",
        "nanoleaf",
        "tapo",
        "nuki",
        "netatmo",
        "samsung_tv",
        "hdhomerun",
    }
)


def collect_smart_home_observe_stub(
    adapter_id: str, *, now: float | None = None
) -> dict:
    """Honest Not-configured stub for smart-home families without live adapters."""
    stamp = time.time() if now is None else float(now)
    canonical = "hue" if adapter_id == "philips_hue" else adapter_id
    return {
        "adapter_id": canonical,
        "requested_adapter_id": adapter_id,
        "status": "Not configured",
        "reason": "live_collector_not_configured",
        "observe_only": True,
        "writes_disabled": True,
        "live_adapter": False,
        "adapter_status": "observe_stub",
        "physical_writes": False,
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
    controllers = snap.get("controllers") if isinstance(snap, dict) else []
    has_controllers = isinstance(controllers, list) and bool(controllers)
    stale = has_controllers and any(
        isinstance(row, dict) and row.get("controller") == "stale" for row in controllers
    )
    if stale:
        status = "stale"
    elif has_controllers:
        status = "ok"
    else:
        status = "Unknown"
    return {
        "adapter_id": "fibaro",
        "collector": "fibaro_health",
        "snapshot": snap,
        "controller_ok": has_controllers and not stale,
        "noncritical": True,
        "unsafe_actuator_ops": False,
        "status": status,
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
        "provenance": "database",
        "freshness": "stale" if stale else None,
    }


def collect_hue(
    *,
    enrollment: list | None = None,
    reader: Callable | None = None,
    now: float | None = None,
) -> dict:
    """Hue Bridge observe — enrollment + injectable reader, else honest stub."""
    stamp = time.time() if now is None else float(now)
    if not enrollment:
        return {**collect_smart_home_observe_stub("hue", now=stamp), "collector": "hue_health"}
    from .hue_health import hue_health_observe

    out = hue_health_observe(enrollment, reader=reader)
    return {
        **out,
        "adapter_id": "hue",
        "collector": "hue_health",
        "observed": stamp,
    }


def collect_smarthome_http_family(
    adapter_id: str,
    *,
    enrollment: list | None = None,
    reader: Callable | None = None,
    now: float | None = None,
) -> dict:
    """Nanoleaf / Tapo / Nuki enrollment-gated observe."""
    stamp = time.time() if now is None else float(now)
    family = adapter_id
    if not enrollment:
        return {
            **collect_smart_home_observe_stub(family, now=stamp),
            "collector": "smarthome_http_observe",
        }
    from .smarthome_http_observe import smarthome_http_observe

    out = smarthome_http_observe(family, enrollment, reader=reader)
    return {
        **out,
        "adapter_id": family,
        "collector": "smarthome_http_observe",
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
    devices = snap.get("devices") if isinstance(snap, dict) else []
    has_devices = isinstance(devices, list) and bool(devices)
    stale = has_devices and any(
        isinstance(row, dict) and row.get("status") == "stale" for row in devices
    )
    if stale:
        status = "stale"
    elif has_devices:
        status = "ok"
    else:
        status = "Unknown"
    return {
        "adapter_id": "malachov",
        "collector": "malachov_integration",
        "snapshot": snap,
        "observe_only": True,
        "writes_disabled": True,
        "status": status,
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
        "provenance": "database",
        "freshness": "stale" if stale else None,
    }


def collect_grafana_prometheus(
    *,
    probes: dict | None = None,
    opener=None,
    now: float | None = None,
) -> dict:
    stamp = time.time() if now is None else float(now)
    probes = dict(probes) if isinstance(probes, dict) else {}
    opener_ran = False
    if not probes and opener is not None:
        from .monitoring_direct_health import monitoring_direct_health

        prom = monitoring_direct_health("prometheus", opener=opener, clock=lambda: stamp)
        graf = monitoring_direct_health("grafana", opener=opener, clock=lambda: stamp)
        loki = monitoring_direct_health("loki", opener=opener, clock=lambda: stamp)
        opener_ran = True
        probes = {
            "prometheus_up": prom.get("status") == "healthy",
            "grafana_up": graf.get("status") == "healthy",
            "loki_up": loki.get("status") == "healthy",
            "direct": {"prometheus": prom, "grafana": graf, "loki": loki},
            "freshness_ok": True,
        }
    if not probes:
        return {
            "adapter_id": "grafana_prometheus",
            "status": "Not configured",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "automatic_write": False,
        }
    prom_up = probes.get("prometheus_up")
    graf_up = probes.get("grafana_up")
    loki_up = probes.get("loki_up")
    # Combined stack is never ok unless Loki is explicitly up (F-HONESTY-4/4b).
    if loki_up is False:
        status = "Degraded"
    elif prom_up is True and graf_up is True and loki_up is True:
        status = "ok"
    elif prom_up is False or graf_up is False:
        status = "Degraded"
    else:
        status = "Unknown"
    # F-HONESTY-5b: provenance follows whether the opener actually ran.
    provenance = "bound" if opener_ran else "injected"
    return {
        "adapter_id": "grafana_prometheus",
        "collector": "application_health/monitoring_direct_health",
        "prometheus_up": prom_up,
        "grafana_up": graf_up,
        "loki_up": loki_up,
        "collectors": probes.get("collectors") if isinstance(probes.get("collectors"), list) else [],
        "freshness_ok": probes.get("freshness_ok"),
        "direct": probes.get("direct") if isinstance(probes.get("direct"), dict) else {},
        "status": status,
        "provenance": provenance,
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def collect_loki(*, opener=None, probe: dict | None = None, now: float | None = None) -> dict:
    """Dedicated Loki readiness collector — never folded into silent Grafana success."""
    stamp = time.time() if now is None else float(now)
    if isinstance(probe, dict) and probe:
        healthy = probe.get("status") == "healthy" or probe.get("loki_up") is True
        return {
            "adapter_id": "loki",
            "collector": "monitoring_direct_health",
            "loki_up": healthy,
            "probe": probe,
            "status": "ok" if healthy else "Degraded",
            "provenance": "injected",
            "authority": "none",
            "automatic_write": False,
            "observed": stamp,
        }
    if opener is None:
        return {
            "adapter_id": "loki",
            "status": "Not configured",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "automatic_write": False,
        }
    from .monitoring_direct_health import monitoring_direct_health

    result = monitoring_direct_health("loki", opener=opener, clock=lambda: stamp)
    healthy = result.get("status") == "healthy"
    return {
        "adapter_id": "loki",
        "collector": "monitoring_direct_health",
        "loki_up": healthy,
        "probe": result,
        "status": "ok" if healthy else ("Degraded" if result.get("status") == "unhealthy" else "Unknown"),
        "provenance": "bound",
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def collect_ubuntu_nuc(
    *,
    database: str | None = None,
    observation: dict | None = None,
    enrollment: list | None = None,
    host_probes: dict | None = None,
    now: float | None = None,
) -> dict:
    """Ubuntu NUC control-plane RO collector — never aliases Raspberry Pi."""
    stamp = time.time() if now is None else float(now)
    from .nuc_control_plane import nuc_control_plane_snapshot, project_nuc_health
    from .ubuntu_host_adapter import capability_contract, network_observation

    host_network = None
    if isinstance(host_probes, dict) and host_probes:
        try:
            host_network = network_observation(
                links=host_probes.get("links"),
                routes=host_probes.get("routes"),
                dns_ok=host_probes.get("dns_ok"),
                internet_ok=host_probes.get("internet_ok"),
                management_ok=host_probes.get("management_ok"),
                observed=stamp,
            )
        except (ValueError, TypeError, KeyError) as exc:
            return {
                "adapter_id": "ubuntu_nuc",
                "collector": "nuc_control_plane+ubuntu_host_adapter",
                "status": "Not configured",
                "reason": "invalid_host_probes",
                "detail": type(exc).__name__,
                "not_raspberry_pi": True,
                "capability": capability_contract(),
                "provenance": "injected",
                "authority": "none",
                "automatic_write": False,
                "observed": stamp,
            }

    control_plane = None
    if isinstance(observation, dict) and observation:
        from .nuc_control_plane import nuc_control_plane_enrollment

        try:
            specs = nuc_control_plane_enrollment(
                enrollment
                if isinstance(enrollment, list)
                else [{"device": "ubuntu_nuc", "require_independent_probes": True}]
            )
            control_plane = project_nuc_health(specs[0], observation)
        except ValueError as exc:
            return {
                "adapter_id": "ubuntu_nuc",
                "collector": "nuc_control_plane+ubuntu_host_adapter",
                "status": "Not configured",
                "reason": str(exc),
                "not_raspberry_pi": True,
                "capability": capability_contract(),
                "authority": "none",
                "automatic_write": False,
                "observed": stamp,
            }
    elif database:
        snap = nuc_control_plane_snapshot(database, now=stamp)
        control_plane = snap.get("control_plane") if isinstance(snap, dict) else None
        if isinstance(control_plane, dict) and control_plane.get("status") == "stale":
            return {
                "adapter_id": "ubuntu_nuc",
                "collector": "nuc_control_plane+ubuntu_host_adapter",
                "control_plane": control_plane,
                "host_network": host_network,
                "not_raspberry_pi": True,
                "capability": capability_contract(),
                "status": "stale",
                "freshness": "stale",
                "authority": "none",
                "automatic_write": False,
                "observed": snap.get("observed") if isinstance(snap, dict) else stamp,
            }

    if control_plane is None and host_network is None:
        return {
            "adapter_id": "ubuntu_nuc",
            "collector": "nuc_control_plane+ubuntu_host_adapter",
            "status": "Not configured",
            "reason": "live_collector_not_configured",
            "not_raspberry_pi": True,
            "capability": capability_contract(),
            "authority": "none",
            "automatic_write": False,
        }

    cp_status = control_plane.get("status") if isinstance(control_plane, dict) else None
    independent = (
        control_plane.get("independent_probes_present") is True
        if isinstance(control_plane, dict)
        else False
    )
    if cp_status == "observed" and independent:
        status = "ok"
    elif cp_status == "warning" and independent:
        status = "Degraded"
    elif cp_status == "unknown" or (control_plane and not independent):
        status = "Unknown"
        if isinstance(control_plane, dict) and control_plane.get("failure_kind") == "missing_independent_probes":
            return {
                "adapter_id": "ubuntu_nuc",
                "collector": "nuc_control_plane+ubuntu_host_adapter",
                "control_plane": control_plane,
                "host_network": host_network,
                "not_raspberry_pi": True,
                "capability": capability_contract(),
                "status": "Not configured",
                "reason": "missing_independent_probes",
                "authority": "none",
                "automatic_write": False,
                "observed": stamp,
            }
    elif host_network is not None and control_plane is None:
        # Host network inventory alone is not independent control-plane evidence.
        return {
            "adapter_id": "ubuntu_nuc",
            "collector": "nuc_control_plane+ubuntu_host_adapter",
            "control_plane": None,
            "host_network": host_network,
            "not_raspberry_pi": True,
            "capability": capability_contract(),
            "status": "Unknown",
            "reason": "host_probes_without_independent_control_plane",
            "provenance": "injected",
            "authority": "none",
            "automatic_write": False,
            "observed": stamp,
        }
    else:
        status = "Unknown"

    provenance = "database" if database and not (isinstance(observation, dict) and observation) else "injected"
    return {
        "adapter_id": "ubuntu_nuc",
        "collector": "nuc_control_plane+ubuntu_host_adapter",
        "control_plane": control_plane,
        "host_network": host_network,
        "not_raspberry_pi": True,
        "capability": capability_contract(),
        "status": status,
        "provenance": provenance,
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def collect_docker(
    *,
    enrollment: list | dict | None = None,
    observations: list | None = None,
    runner=None,
    now: float | None = None,
) -> dict:
    """Read-only Docker container observe — recovery writes stay gated elsewhere."""
    stamp = time.time() if now is None else float(now)
    from .docker_recovery import docker_recovery_enrollment
    from .production_device_adapters import observe_docker_container

    bindings: dict = {}
    if isinstance(enrollment, dict):
        bindings = enrollment
    elif isinstance(enrollment, list) and enrollment:
        try:
            bindings = docker_recovery_enrollment(enrollment)
        except ValueError as exc:
            return {
                "adapter_id": "docker",
                "collector": "observe_docker_container",
                "status": "Not configured",
                "reason": str(exc),
                "containers": [],
                "authority": "none",
                "automatic_write": False,
                "observed": stamp,
            }

    containers: list[dict] = []
    if isinstance(observations, list) and observations:
        for row in observations:
            if not isinstance(row, dict):
                continue
            containers.append(
                {
                    "Id": row.get("Id") or row.get("container_id"),
                    "State": row.get("State") or row.get("status"),
                    "Name": row.get("Name") or row.get("service") or row.get("name"),
                    "Health": row.get("Health"),
                    "RestartPolicy": row.get("RestartPolicy"),
                    "protocol": "docker",
                    "service": row.get("service"),
                }
            )
    elif bindings and runner is not None:
        for instance, target in bindings.items():
            container_id = target.get("container_id") if isinstance(target, dict) else None
            if not isinstance(container_id, str):
                continue
            try:
                observed = observe_docker_container(
                    container_id,
                    name=target.get("service") if isinstance(target, dict) else None,
                    runner=runner,
                )
                containers.append({**observed, "instance": instance, "service": target.get("service")})
            except (ValueError, OSError, RuntimeError) as exc:
                containers.append(
                    {
                        "instance": instance,
                        "service": target.get("service") if isinstance(target, dict) else None,
                        "error": type(exc).__name__,
                        "protocol": "docker",
                    }
                )

    if not containers and not bindings:
        return {
            "adapter_id": "docker",
            "collector": "observe_docker_container",
            "status": "Not configured",
            "reason": "live_collector_not_configured",
            "containers": [],
            "authority": "none",
            "automatic_write": False,
        }
    if not containers:
        return {
            "adapter_id": "docker",
            "collector": "observe_docker_container",
            "status": "Unknown",
            "reason": "observation_or_runner_required",
            "enrollment_count": len(bindings),
            "containers": [],
            "authority": "none",
            "automatic_write": False,
            "observed": stamp,
            # List enrollment without container_id never inspects; unused runner is not live.
            "provenance": "injected",
        }

    running = sum(1 for c in containers if c.get("State") == "running")
    errors = sum(1 for c in containers if c.get("error"))
    if errors and running == 0:
        status = "Unreachable"
    elif running == len(containers):
        status = "ok"
    elif running > 0:
        status = "Degraded"
    else:
        status = "Unknown"
    provenance = "injected" if isinstance(observations, list) and observations else "runner"
    return {
        "adapter_id": "docker",
        "collector": "observe_docker_container",
        "containers": containers,
        "running_count": running,
        "enrollment_count": len(bindings),
        "status": status,
        "provenance": provenance,
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def collect_systemd(
    *,
    units: list | None = None,
    observations: list | None = None,
    runner=None,
    now: float | None = None,
) -> dict:
    """Read-only systemd unit observe via existing production probe."""
    stamp = time.time() if now is None else float(now)
    from .production_device_adapters import _run_systemd_probe
    from .ubuntu_host_adapter import systemd_health_contract

    rows: list[dict] = []
    if isinstance(observations, list) and observations:
        for row in observations:
            if not isinstance(row, dict):
                continue
            unit = row.get("unit") or row.get("Id")
            if not isinstance(unit, str):
                continue
            try:
                contract = systemd_health_contract(
                    unit,
                    active_state=row.get("ActiveState") or row.get("active_state") or "inactive",
                    invocation_id=row.get("InvocationID") or row.get("invocation_id") or "unknown",
                )
            except ValueError:
                contract = {"unit": unit, "authority": "none"}
            rows.append({**row, **contract, "protocol": "systemd"})
    elif isinstance(units, list) and units and runner is not None:
        for unit in units:
            if not isinstance(unit, str):
                continue
            try:
                probed = _run_systemd_probe(unit, runner=runner)
                rows.append(probed)
            except (ValueError, OSError, RuntimeError) as exc:
                rows.append({"unit": unit, "error": type(exc).__name__, "protocol": "systemd"})

    if not rows:
        return {
            "adapter_id": "systemd",
            "collector": "production_device_adapters.systemd_probe",
            "status": "Not configured",
            "reason": "live_collector_not_configured",
            "units": [],
            "authority": "none",
            "automatic_write": False,
        }

    active = sum(1 for r in rows if r.get("ActiveState") == "active")
    if active == len(rows):
        status = "ok"
    elif active > 0:
        status = "Degraded"
    else:
        status = "Unknown"
    provenance = "injected" if isinstance(observations, list) and observations else "runner"
    return {
        "adapter_id": "systemd",
        "collector": "production_device_adapters.systemd_probe",
        "units": rows,
        "active_count": active,
        "status": status,
        "provenance": provenance,
        "authority": "none",
        "automatic_write": False,
        "observed": stamp,
    }


def run_real_adapter_collection(adapter_id: str, context: dict | None = None) -> dict:
    """Dispatch to real collectors — never invent endpoints."""
    ctx = context if isinstance(context, dict) else {}
    now = ctx.get("now")
    stamp = time.time() if now is None else float(now)

    def _ctx_provenance() -> str | None:
        injected = any(
            ctx.get(key) not in (None, {}, [])
            for key in ("observation", "observations", "probes", "host_probes")
        ) or (isinstance(ctx.get("probe"), dict) and bool(ctx.get("probe")))
        # Unused live hooks must not invent bound provenance (F-HONESTY-5g).
        # Collectors that actually ran I/O set provenance themselves.
        if injected:
            return "injected"
        return None

    def _finish(payload: dict) -> dict:
        out = dict(payload or {})
        if "provenance" not in out:
            inferred = _ctx_provenance()
            if inferred:
                out["provenance"] = inferred
        established = out.get("provenance")
        if established not in TRUSTED_LIVE_PROVENANCE:
            established = None
        stamped = annotate_honesty(out, now=stamp)
        # Dispatch-only: observed after this collector actually established trusted provenance.
        if (
            established in TRUSTED_LIVE_PROVENANCE
            and stamped.get("provenance") == established
            and stamped.get("honesty_class") == "inferred"
            and stamped.get("status") in ("ok", "healthy", "observed", "warning")
        ):
            stamped["honesty_class"] = "observed"
        return stamped

    def _safe(fn):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 — fail closed, never crash dispatch
            return _finish(
                {
                    "adapter_id": adapter_id,
                    "status": "unavailable",
                    "reason": "collector_exception",
                    "detail": type(exc).__name__,
                    "authority": "none",
                    "automatic_write": False,
                    "physical_writes": False,
                    "production_go": False,
                    "observed": stamp,
                }
            )

    if adapter_id == "ccr2004" or adapter_id == "mikrotik":
        return _finish(collect_ccr2004(transport=ctx.get("transport"), enrollment=ctx.get("enrollment"), now=now))
    if adapter_id in ("starlink", "teltonika", "wan"):
        wan = collect_wan_paths(
            database=ctx.get("database"),
            enrollment=ctx.get("enrollment"),
            reader=ctx.get("reader"),
            management_reader=ctx.get("management_reader"),
            now=now,
        )
        if adapter_id in ("starlink", "teltonika"):
            paths = [p for p in wan.get("paths", []) if p.get("family") == adapter_id]
            return _finish({**wan, "adapter_id": adapter_id, "paths": paths, "family": adapter_id})
        return _finish(wan)
    if adapter_id == "technitium":
        peer = ctx.get("peer") or "dns1"
        return _finish(
            collect_technitium_peer(
                peer=peer,
                probe=ctx.get("probe"),
                expected_record=ctx.get("expected_record"),
                topology_generation=ctx.get("topology_generation"),
                now=now,
            )
        )
    if adapter_id == "zyxel":
        return _finish(collect_zyxel(database=ctx.get("database"), now=now))
    if adapter_id == "qnap":
        return _finish(
            collect_qnap(
                session=ctx.get("session"),
                storage=ctx.get("storage"),
                auth_probe=ctx.get("auth_probe"),
                profile=ctx.get("profile"),
                now=now,
            )
        )
    if adapter_id == "plex":
        return _finish(collect_plex(observation=ctx.get("observation"), qnap_ok=ctx.get("qnap_ok"), now=now))
    if adapter_id in ("ubuntu_nuc", "ubuntu", "nuc"):
        return _safe(
            lambda: _finish(
                collect_ubuntu_nuc(
                    database=ctx.get("database"),
                    observation=ctx.get("observation"),
                    enrollment=ctx.get("enrollment"),
                    host_probes=ctx.get("host_probes"),
                    now=now,
                )
            )
        )
    if adapter_id == "raspberry_pi":
        return _finish(collect_raspberry_pi(database=ctx.get("database"), now=now))
    if adapter_id == "docker":
        docker_obs = ctx.get("observations")
        if docker_obs is None and isinstance(ctx.get("observation"), list):
            docker_obs = ctx.get("observation")
        elif docker_obs is None and isinstance(ctx.get("observation"), dict):
            docker_obs = [ctx["observation"]]
        return _finish(
            collect_docker(
                enrollment=ctx.get("enrollment"),
                observations=docker_obs,
                runner=ctx.get("runner") or ctx.get("docker_runner"),
                now=now,
            )
        )
    if adapter_id == "systemd":
        systemd_obs = ctx.get("observations")
        if systemd_obs is None and isinstance(ctx.get("observation"), list):
            systemd_obs = ctx.get("observation")
        elif systemd_obs is None and isinstance(ctx.get("observation"), dict):
            systemd_obs = [ctx["observation"]]
        return _finish(
            collect_systemd(
                units=ctx.get("units"),
                observations=systemd_obs,
                runner=ctx.get("runner") or ctx.get("systemd_runner"),
                now=now,
            )
        )
    if adapter_id == "cloudflare_tunnel":
        return _finish(collect_cloudflare(observation=ctx.get("observation"), now=now))
    if adapter_id == "fibaro":
        return _finish(collect_fibaro(database=ctx.get("database"), now=now))
    if adapter_id in ("hue", "philips_hue"):
        return _finish(
            collect_hue(
                enrollment=ctx.get("enrollment"),
                reader=ctx.get("reader") or ctx.get("http_get") or ctx.get("transport"),
                now=now,
            )
        )
    if adapter_id in ("nanoleaf", "tapo", "nuki", "netatmo", "samsung_tv", "hdhomerun"):
        return _finish(
            collect_smarthome_http_family(
                adapter_id,
                enrollment=ctx.get("enrollment"),
                reader=ctx.get("reader") or ctx.get("http_get") or ctx.get("transport"),
                now=now,
            )
        )
    if adapter_id in SMART_HOME_OBSERVE_STUB_IDS:
        return _finish(collect_smart_home_observe_stub(adapter_id, now=now))
    if adapter_id == "malachov":
        return _finish(collect_malachov(database=ctx.get("database"), now=now))
    if adapter_id in ("grafana_prometheus", "grafana", "prometheus"):
        out = collect_grafana_prometheus(
            probes=ctx.get("probes"),
            opener=ctx.get("opener"),
            now=now,
        )
        if adapter_id in ("grafana", "prometheus"):
            out = {**out, "adapter_id": adapter_id, "component": adapter_id}
        return _finish(out)
    if adapter_id == "loki":
        return _finish(
            collect_loki(opener=ctx.get("opener"), probe=ctx.get("probe") or ctx.get("probes"), now=now)
        )
    if adapter_id == "homebridge":
        return _finish(
            collect_homebridge(
                enrollment=ctx.get("enrollment"),
                http_get=ctx.get("http_get") or ctx.get("transport"),
                now=now,
            )
        )
    if adapter_id == "crs_priority":
        if callable(ctx.get("transport")):
            try:
                payload = ctx["transport"]()
            except Exception as exc:
                return _finish(
                    {
                        "adapter_id": adapter_id,
                        "status": "Unreachable",
                        "reason": type(exc).__name__,
                        "authority": "none",
                        "automatic_write": False,
                    }
                )
            parsed = parse_routeros_rest_bundle(payload if isinstance(payload, dict) else {})
            optical = payload.get("optical") if isinstance(payload, dict) else None
            return _finish(
                {
                    "adapter_id": adapter_id,
                    "assets": ["CRS310", "CRS328"],
                    "collector": "mikrotik_switch_rest",
                    "parsed": parsed,
                    "optical": optical if isinstance(optical, dict) else {},
                    "status": "ok" if parsed.get("identity") else "Unknown",
                    "authority": "none",
                    "automatic_write": False,
                    "observed": stamp,
                    "provenance": "bound",
                }
            )
        return _finish(
            {
                "adapter_id": adapter_id,
                "status": "Not configured",
                "reason": "collector_transport_required",
                "authority": "none",
                "automatic_write": False,
            }
        )
    return _finish(
        {
            "adapter_id": adapter_id,
            "status": "Unsupported",
            "authority": "none",
            "automatic_write": False,
        }
    )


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
    defer_verified_finalize: bool = False,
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
    from resolver.application.orchestration.runtime_integration import execute_supported_software_adapter

    # BUG-XXXIV-006: Technitium start-only — never arm generic stop rollback.
    if adapter_id == "technitium":
        rollback_on_failure = False
        defer_verified_finalize = True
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
        defer_verified_finalize=defer_verified_finalize,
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
