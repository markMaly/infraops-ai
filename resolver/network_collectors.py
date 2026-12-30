"""Production-capable read-only network discovery collectors (RC-01 / RC-02).

RFC SNMPv3 USM authPriv (pysnmp), MikroTik RouterOS REST (HTTPS),
RouterOS CLI topology reuse, Zyxel Nebula. TEST_INJECT is hermetic-only and
rejected in production. Synthetic/inject results are never live evidence
(BUG-FR-029/030).
"""
from __future__ import annotations

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from resolver.network_protocol_transports import (
    OID_SYS_NAME,
    OID_SYS_UPTIME,
    SNMP_DEFAULT_PORT,
    CollectorTarget,
    MikrotikRestCredentials,
    MikrotikRestTransport,
    RfcSnmpV3Transport,
    RouterOsCliTransport,
    SnmpV3Credentials,
    TransportError,
    transport_normalize_mac,
    parse_link_speed_mbps,
    reconcile_identities,
    reconcile_sites,
)
from resolver.worker_inputs import deployment_is_production, test_inject_enabled

SITES = frozenset({"bernolakovo", "malachov"})


def _env_json(name: str, default: Any) -> Any:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


def _force_non_live(payload: dict[str, Any]) -> dict[str, Any]:
    """BUG-FR-029/030: synthetic/inject/fixture data can never be live evidence."""
    out = dict(payload)
    out["live_production_evidence"] = False
    out["live_fleet"] = False
    out.setdefault("_provenance", "synthetic_test_inject")
    # Strip any caller attempt to claim live.
    if out.get("invented_data") is True or str(out.get("_provenance") or "").startswith("synthetic"):
        out["live_production_evidence"] = False
        out["live_fleet"] = False
    return out


def _is_live_evidence(row: dict[str, Any] | None) -> bool:
    if not isinstance(row, dict):
        return False
    if row.get("live_production_evidence") is not True:
        return False
    prov = str(row.get("_provenance") or "")
    if prov.startswith("synthetic") or row.get("invented_data") is True:
        return False
    if row.get("status") == "injected" or row.get("source", "").startswith("TEST_INJECT"):
        return False
    return True


def _inject_payload(flag: str, env_name: str) -> dict[str, Any] | None:
    """Hermetic inject only — production markers raise / return None (RC-02)."""
    if deployment_is_production():
        # Hard reject even if flag set.
        if os.environ.get(flag) == "1" or os.environ.get(env_name):
            raise RuntimeError(f"TEST_INJECT forbidden in production:{flag}")
        return None
    if not test_inject_enabled(flag):
        return None
    payload = _env_json(env_name, None)
    if not isinstance(payload, dict):
        return None
    return _force_non_live(payload)


def _parse_positive_int(raw: Any, *, default: int | None = None, name: str = "int") -> int | None:
    """BUG-FR-031: numeric config isolated from credentials / passphrases."""
    if raw is None or raw == "":
        return default
    if isinstance(raw, bool):
        raise ValueError(f"invalid_{name}")
    if isinstance(raw, int):
        value = raw
    elif isinstance(raw, str) and raw.strip().isdigit():
        value = int(raw.strip())
    else:
        raise ValueError(f"invalid_{name}")
    if not (1 <= value <= 65535) and name == "port":
        raise ValueError("invalid_port")
    return value


def _parse_positive_float(raw: Any, *, default: float, lo: float, hi: float) -> float:
    try:
        value = float(raw if raw is not None and raw != "" else default)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, value))


def _status_rank(status: str) -> int:
    order = {
        "verified": 6,
        "ok": 5,
        "reachable": 4,
        "configured": 3,
        "degraded": 2,
        "unavailable": 1,
        "not_configured": 0,
        "injected": 0,
    }
    return order.get(status, 0)


def load_collector_targets() -> list[CollectorTarget]:
    """Load enrolled collector targets from INFRAOPS_NETWORK_COLLECTORS_JSON."""
    raw = _env_json("INFRAOPS_NETWORK_COLLECTORS_JSON", [])
    if not isinstance(raw, list):
        return []
    targets: list[CollectorTarget] = []
    for row in raw:
        if not isinstance(row, dict):
            continue
        site = str(row.get("site") or "").strip().lower()
        if site not in SITES:
            continue
        device_id = str(row.get("device_id") or "").strip()
        if not device_id:
            continue
        transport = str(row.get("transport") or "mikrotik_rest").strip()
        rest = None
        snmp = None
        if transport == "mikrotik_rest" and isinstance(row.get("rest"), dict):
            r = row["rest"]
            try:
                timeout = _parse_positive_float(r.get("timeout_seconds"), default=5.0, lo=0.5, hi=60.0)
            except Exception:
                timeout = 5.0
            rest = MikrotikRestCredentials(
                origin=str(r.get("origin") or ""),
                username=str(r.get("username") or ""),
                password=str(r.get("password") or ""),
                timeout_seconds=timeout,
                ca_file=str(r["ca_file"]) if isinstance(r.get("ca_file"), str) and r.get("ca_file") else None,
                allow_insecure_http_test=bool(r.get("allow_insecure_http_test") is True),
            )
        if transport == "snmpv3" and isinstance(row.get("snmp"), dict):
            s = row["snmp"]
            # BUG-FR-032: passphrases only — refuse legacy auth_key/priv_key truncate/pad fields.
            legacy_keys = any(
                s.get(k) is not None for k in ("auth_key", "priv_key", "auth_key_b64", "priv_key_b64")
            )
            auth_pass = s.get("auth_passphrase") or s.get("auth")
            priv_pass = s.get("priv_passphrase") or s.get("priv")
            user = s.get("user")
            if (
                not legacy_keys
                and isinstance(user, str)
                and isinstance(auth_pass, str)
                and isinstance(priv_pass, str)
                and len(auth_pass) >= 8
                and len(priv_pass) >= 8
            ):
                snmp = SnmpV3Credentials(
                    user=user,
                    auth_passphrase=auth_pass,
                    priv_passphrase=priv_pass,
                    auth_protocol=str(s.get("auth_protocol") or "SHA"),
                    priv_protocol=str(s.get("priv_protocol") or "AES"),
                    security_engine_id=str(s["security_engine_id"])
                    if isinstance(s.get("security_engine_id"), str) and s.get("security_engine_id")
                    else None,
                )
        try:
            port = _parse_positive_int(
                row.get("port"),
                default=SNMP_DEFAULT_PORT if transport == "snmpv3" else None,
                name="port",
            )
        except ValueError:
            continue
        # BUG-FR-048: do not enroll hollow snmpv3 targets (legacy keys / missing USM).
        if transport == "snmpv3" and snmp is None:
            continue
        if transport == "mikrotik_rest" and rest is None:
            continue
        targets.append(
            CollectorTarget(
                device_id=device_id,
                site=site,
                role=str(row.get("role") or "switch"),
                transport=transport,
                rest=rest,
                snmp=snmp,
                host=str(row.get("host") or "") or None,
                port=port,
                poll_interval_seconds=_parse_positive_float(
                    row.get("poll_interval_seconds"), default=60.0, lo=5.0, hi=3600.0
                ),
                stale_after_seconds=_parse_positive_float(
                    row.get("stale_after_seconds"), default=300.0, lo=30.0, hi=86400.0
                ),
            )
        )
    return targets


def _collect_snmp_target(target: CollectorTarget, *, transport: Any | None = None) -> dict[str, Any]:
    now = time.time()
    created_session = False
    if transport is None:
        if not target.snmp or not target.host:
            return {
                "ok": True,
                "collector": "snmpv3",
                "device_id": target.device_id,
                "site": target.site,
                "status": "not_configured",
                "reason": "snmpv3_credentials_or_endpoint_missing",
                "live_production_evidence": False,
                "authority": "none",
                "physical_writes": False,
                "observed_at": now,
            }
        port = int(target.port or SNMP_DEFAULT_PORT)
        transport = RfcSnmpV3Transport(
            host=target.host,
            port=port,
            creds=target.snmp,
            timeout_seconds=min(10.0, max(1.0, target.poll_interval_seconds / 4)),
            deadline_seconds=min(30.0, max(5.0, target.poll_interval_seconds)),
        )
        created_session = True
    try:
        try:
            sys_payload = transport.get([OID_SYS_NAME, OID_SYS_UPTIME])
            if hasattr(transport, "collect_if_mib"):
                if_payload = transport.collect_if_mib()
            else:
                if_payload = {"interfaces": []}
            if hasattr(transport, "collect_lldp_mib"):
                lldp_payload = transport.collect_lldp_mib()
            else:
                lldp_payload = {"lldp": []}
        except TransportError as exc:
            return {
                "ok": True,
                "collector": "snmpv3",
                "device_id": target.device_id,
                "site": target.site,
                "status": "unavailable",
                "reason": str(exc),
                "live_production_evidence": False,
                "authority": "none",
                "physical_writes": False,
                "observed_at": now,
            }
    finally:
        if created_session and hasattr(transport, "close"):
            transport.close()
    values = sys_payload.get("values") if isinstance(sys_payload, dict) else {}
    if not isinstance(values, dict):
        values = {}
    interfaces = if_payload.get("interfaces") if isinstance(if_payload, dict) else []
    lldp = lldp_payload.get("lldp") if isinstance(lldp_payload, dict) else []
    if not isinstance(interfaces, list):
        interfaces = []
    if not isinstance(lldp, list):
        lldp = []
    # BUG-FR-039: exception-only GETs never count as verified sysName.
    sys_name = None
    for bind in sys_payload.get("varbinds") or []:
        if not isinstance(bind, dict):
            continue
        if bind.get("exception"):
            continue
        oid = str(bind.get("oid") or "")
        if oid == OID_SYS_NAME or oid.endswith(".1.5.0") or oid.endswith("sysName.0"):
            sys_name = bind.get("value")
            break
    if sys_name is None:
        for key, val in values.items():
            if key == OID_SYS_NAME or str(key).endswith(".1.5.0"):
                sys_name = val
                break
    substantive = bool(sys_name) or bool(interfaces) or bool(lldp)
    live = bool(sys_payload.get("live_production_evidence") is True and substantive)
    status = "verified" if live else ("reachable" if substantive else "unavailable")
    if not substantive and int(sys_payload.get("exceptions") or 0) > 0:
        status = "unavailable"
        live = False
    return {
        "ok": True,
        "collector": "snmpv3",
        "device_id": target.device_id,
        "site": target.site,
        "status": status,
        "sysName": sys_name,
        "sysUpTime": values.get(OID_SYS_UPTIME),
        "interfaces": interfaces,
        "lldp_neighbors": lldp,
        "identity": {"sysName": sys_name, "device_id": target.device_id, "site": target.site},
        "values": values,
        "live_production_evidence": live,
        "authority": "none",
        "physical_writes": False,
        "observed_at": now,
        "freshness_seconds": 0.0,
        "stale_after_seconds": target.stale_after_seconds,
        "link_class": "observed" if live else "inferred",
        "protocol": "snmpv3_usm_authpriv",
        "speed_unit": "Mbps",
    }


def _collect_mikrotik_rest(
    target: CollectorTarget,
    *,
    transport: MikrotikRestTransport | None = None,
) -> dict[str, Any]:
    now = time.time()
    if transport is None:
        if not target.rest or not target.rest.origin or not target.rest.username:
            return {
                "ok": True,
                "collector": "mikrotik_rest",
                "device_id": target.device_id,
                "site": target.site,
                "status": "not_configured",
                "reason": "mikrotik_rest_credentials_missing",
                "live_production_evidence": False,
                "authority": "none",
                "physical_writes": False,
                "observed_at": now,
            }
        transport = MikrotikRestTransport(creds=target.rest)
    try:
        tables = transport.fetch_tables()
    except TransportError as exc:
        return {
            "ok": True,
            "collector": "mikrotik_rest",
            "device_id": target.device_id,
            "site": target.site,
            "status": "unavailable",
            "reason": str(exc),
            "live_production_evidence": False,
            "authority": "none",
            "physical_writes": False,
            "observed_at": now,
        }
    identity = tables.get("identity") if isinstance(tables.get("identity"), dict) else {}
    arp = tables.get("arp") if isinstance(tables.get("arp"), list) else []
    neighbors = tables.get("neighbors") if isinstance(tables.get("neighbors"), list) else []
    bridge_host = tables.get("bridge_host") if isinstance(tables.get("bridge_host"), list) else []
    interfaces = tables.get("interfaces") if isinstance(tables.get("interfaces"), list) else []
    ethernet = tables.get("ethernet") if isinstance(tables.get("ethernet"), list) else []
    # Interface speed/errors/link when present on REST objects.
    # BUG-FR-028: never treat actual-mtu / MTU as speed. Merge ethernet optics by name.
    by_name: dict[str, dict[str, Any]] = {}
    for row in interfaces + ethernet:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or row.get(".id") or "").strip()
        if not name:
            continue
        entry = by_name.setdefault(
            name,
            {
                "name": name,
                "type": None,
                "running": None,
                "disabled": None,
                "mtu": None,
                "speed_mbps": None,
                "speed_unit": "Mbps",
                "rx_error": None,
                "tx_error": None,
                "rx_drop": None,
                "tx_drop": None,
                "rx_byte": None,
                "tx_byte": None,
                "sfp": None,
                "sfp_wavelength": None,
                "sfp_temperature": None,
                "link_class": "observed",
            },
        )
        if row.get("type") is not None:
            entry["type"] = row.get("type")
        if row.get("running") is not None:
            entry["running"] = row.get("running")
        if row.get("disabled") is not None:
            entry["disabled"] = row.get("disabled")
        mtu = row.get("actual-mtu") or row.get("mtu") or row.get("l2mtu")
        if mtu is not None:
            entry["mtu"] = mtu
        # BUG-FR-028/037: never treat MTU as speed; emit Mbps only.
        speed_mbps = parse_link_speed_mbps(row.get("speed") or row.get("sfp-rate"))
        if speed_mbps is not None:
            entry["speed_mbps"] = speed_mbps
            entry["speed_unit"] = "Mbps"
        for src, dst in (
            ("rx-error", "rx_error"),
            ("tx-error", "tx_error"),
            ("rx-drop", "rx_drop"),
            ("tx-drop", "tx_drop"),
        ):
            if row.get(src) is not None:
                entry[dst] = row.get(src)
        if row.get("rx-byte") is not None or row.get("rx-bytes") is not None:
            entry["rx_byte"] = row.get("rx-byte") or row.get("rx-bytes")
        if row.get("tx-byte") is not None or row.get("tx-bytes") is not None:
            entry["tx_byte"] = row.get("tx-byte") or row.get("tx-bytes")
        if row.get("sfp-vendor-name") is not None or row.get("sfp") is not None:
            entry["sfp"] = row.get("sfp-vendor-name") or row.get("sfp")
        if row.get("sfp-wavelength") is not None:
            entry["sfp_wavelength"] = row.get("sfp-wavelength")
        if row.get("sfp-temperature") is not None:
            entry["sfp_temperature"] = row.get("sfp-temperature")
    if_stats = list(by_name.values())
    wifi_tables = []
    for key in ("wireless", "wifi", "wifiwave2"):
        block = tables.get(key)
        if isinstance(block, list) and block:
            wifi_tables.append({"table": key, "rows": block})
    return {
        "ok": True,
        "collector": "mikrotik_rest",
        "device_id": target.device_id,
        "site": target.site,
        "status": "verified" if identity.get("name") else "reachable",
        "identity": identity.get("name"),
        "arp": arp,
        "lldp_neighbors": neighbors,
        "bridge_host": bridge_host,
        "interfaces": if_stats,
        "wifi": wifi_tables,
        "live_production_evidence": True,
        "authority": "none",
        "physical_writes": False,
        "observed_at": now,
        "freshness_seconds": 0.0,
        "stale_after_seconds": target.stale_after_seconds,
        "link_class": "observed",
        "tables_present": sorted(k for k, v in tables.items() if v not in (None, [], {})),
    }


def _collect_routeros_cli(
    target: CollectorTarget,
    *,
    dispatch: Callable[[dict[str, str]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    now = time.time()
    if dispatch is None:
        # Prefer flatten-safe globals (V2.38 embed); package import when available.
        dispatch = globals().get("routeros_topology_dispatch")
        if dispatch is None:
            try:
                from resolver.routeros_topology_read import routeros_topology_dispatch as dispatch
            except Exception:
                dispatch = None
    if dispatch is None:
        return {
            "ok": True,
            "collector": "routeros_cli",
            "device_id": target.device_id,
            "site": target.site,
            "status": "not_configured",
            # BUG-FR-043: honest when flatten stripped the package import.
            "reason": "not_embedded_in_v238_runtime",
            "live_production_evidence": False,
            "authority": "none",
            "physical_writes": False,
            "observed_at": now,
        }
    transport = RouterOsCliTransport(device=target.device_id, dispatch=dispatch)
    out: dict[str, Any] = {
        "ok": True,
        "collector": "routeros_cli",
        "device_id": target.device_id,
        "site": target.site,
        "authority": "none",
        "physical_writes": False,
        "observed_at": now,
        "stale_after_seconds": target.stale_after_seconds,
        "link_class": "observed",
    }
    rows_by_kind = {}
    degraded = False
    for kind in ("arp", "neighbors", "fdb"):
        try:
            result = transport.fetch_kind(kind)
        except Exception as exc:  # noqa: BLE001
            degraded = True
            rows_by_kind[kind] = {"status": "unavailable", "reason": type(exc).__name__}
            continue
        if not isinstance(result, dict) or result.get("status") != "observed":
            degraded = True
            rows_by_kind[kind] = result if isinstance(result, dict) else {"status": "unavailable"}
            continue
        rows_by_kind[kind] = result
    out["topology"] = rows_by_kind
    out["status"] = "degraded" if degraded else "verified"
    out["live_production_evidence"] = any(
        isinstance(v, dict) and v.get("status") == "observed" for v in rows_by_kind.values()
    )
    return out


def _collect_zyxel_nebula(
    target: CollectorTarget,
    *,
    snapshot_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Read-only Zyxel Nebula reuse — never invents clients; no physical writes."""
    now = time.time()
    if snapshot_fn is None:
        snapshot_fn = globals().get("collect_zyxel")
        if snapshot_fn is None:
            try:
                from resolver.production_adapter_runtime import collect_zyxel as snapshot_fn
            except Exception:
                snapshot_fn = None
    if snapshot_fn is None:
        return {
            "ok": True,
            "collector": "zyxel_nebula",
            "device_id": target.device_id,
            "site": target.site,
            "status": "not_configured",
            # BUG-FR-043: honest when flatten stripped the package import.
            "reason": "not_embedded_in_v238_runtime",
            "live_production_evidence": False,
            "authority": "none",
            "physical_writes": False,
            "observed_at": now,
        }
    try:
        snap = snapshot_fn(database=os.environ.get("INFRAOPS_DATABASE") or None, now=now)
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": True,
            "collector": "zyxel_nebula",
            "device_id": target.device_id,
            "site": target.site,
            "status": "unavailable",
            "reason": type(exc).__name__,
            "live_production_evidence": False,
            "authority": "none",
            "physical_writes": False,
            "observed_at": now,
        }
    if not isinstance(snap, dict):
        snap = {}
    status = str(snap.get("status") or "unavailable")
    # BUG-FR-029/030: only explicit live_production_evidence from adapter counts —
    # never promote status strings / synthetic snaps to live.
    live = _is_live_evidence(snap) if isinstance(snap, dict) else False
    return {
        "ok": True,
        "collector": "zyxel_nebula",
        "device_id": target.device_id,
        "site": target.site,
        "status": "verified" if live else status if status != "not_configured" else "configured",
        "snapshot": snap,
        "live_production_evidence": live,
        "authority": "none",
        "physical_writes": False,
        "observed_at": now,
        "freshness_seconds": 0.0,
        "stale_after_seconds": target.stale_after_seconds,
        "link_class": "observed" if live else "inferred",
    }


def collect_target(
    target: CollectorTarget,
    *,
    snmp_transport: Any | None = None,
    mikrotik_transport: MikrotikRestTransport | None = None,
    routeros_dispatch: Callable | None = None,
    zyxel_snapshot_fn: Callable | None = None,
) -> dict[str, Any]:
    if target.transport == "snmpv3":
        return _collect_snmp_target(target, transport=snmp_transport)
    if target.transport == "mikrotik_rest":
        return _collect_mikrotik_rest(target, transport=mikrotik_transport)
    if target.transport == "routeros_cli":
        return _collect_routeros_cli(target, dispatch=routeros_dispatch)
    if target.transport == "zyxel_nebula":
        return _collect_zyxel_nebula(target, snapshot_fn=zyxel_snapshot_fn)
    return {
        "ok": True,
        "collector": target.transport,
        "device_id": target.device_id,
        "site": target.site,
        "status": "not_configured",
        "reason": f"unsupported_transport:{target.transport}",
        "live_production_evidence": False,
        "authority": "none",
        "physical_writes": False,
    }


def collect_snmp_inventory(
    *,
    enrolled: bool = False,
    targets: list[CollectorTarget] | None = None,
    snmp_transport_factory: Callable[[CollectorTarget], Any] | None = None,
    max_workers: int | None = None,
) -> dict[str, Any]:
    """SNMPv3 inventory — real transport or hermetic inject (never live if injected)."""
    injected = _inject_payload("INFRAOPS_SNMP_TEST_INJECT", "TEST_INJECT_SNMP")
    if injected is not None:
        devices = injected.get("devices") if isinstance(injected.get("devices"), list) else []
        return _force_non_live(
            {
                "ok": True,
                "collector": "snmp",
                "status": "injected",
                "devices": devices,
                "authority": "none",
                "invented_data": True,
                "physical_writes": False,
                "live_fleet": False,
                "live_production_evidence": False,
                "source": "TEST_INJECT_SNMP",
                "_provenance": "synthetic_test_inject",
            }
        )

    rows = targets if targets is not None else [t for t in load_collector_targets() if t.transport == "snmpv3"]
    if not rows and not enrolled:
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
            "live_production_evidence": False,
        }
    if not rows and enrolled:
        return {
            "ok": True,
            "collector": "snmp",
            "status": "configured",
            "reason": "enrolled_waiting_for_targets",
            "devices": [],
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
            "live_fleet": False,
            "live_production_evidence": False,
        }

    workers = max_workers or int(os.environ.get("INFRAOPS_NETWORK_COLLECTOR_CONCURRENCY", "4") or 4)
    workers = max(1, min(16, workers))
    devices: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {}
        for target in rows:
            transport = snmp_transport_factory(target) if snmp_transport_factory else None
            futs[pool.submit(_collect_snmp_target, target, transport=transport)] = target
        for fut in as_completed(futs):
            devices.append(fut.result())
    # BUG-FR-044: fleet status is the worst device outcome, not the best peer.
    statuses = {_status_rank(str(d.get("status"))) for d in devices}
    worst = min(statuses) if statuses else 0
    status_name = {
        6: "verified",
        5: "ok",
        4: "reachable",
        3: "configured",
        2: "degraded",
        1: "unavailable",
        0: "not_configured",
    }.get(worst, "unavailable")
    live = bool(devices) and all(_is_live_evidence(d) for d in devices)
    return {
        "ok": True,
        "collector": "snmp",
        "status": status_name if devices else "not_configured",
        "devices": devices,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "live_fleet": live,
        "live_production_evidence": live,
        "concurrency": workers,
    }


def collect_arp_table(
    *,
    enrolled: bool = False,
    targets: list[CollectorTarget] | None = None,
    mikrotik_transport_factory: Callable[[CollectorTarget], MikrotikRestTransport] | None = None,
    routeros_dispatch: Callable | None = None,
    max_workers: int | None = None,
) -> dict[str, Any]:
    """ARP / LLDP / bridge-host via MikroTik REST or RouterOS CLI."""
    injected = _inject_payload("INFRAOPS_ARP_TEST_INJECT", "TEST_INJECT_ARP")
    if injected is not None:
        entries = injected.get("entries") if isinstance(injected.get("entries"), list) else []
        observations = injected.get("observations") if isinstance(injected.get("observations"), list) else []
        return _force_non_live(
            {
                "ok": True,
                "collector": "arp",
                "status": "injected",
                "entries": entries,
                "observations": observations,
                "authority": "none",
                "invented_data": True,
                "physical_writes": False,
                "live_fleet": False,
                "live_production_evidence": False,
                "source": "TEST_INJECT_ARP",
                "_provenance": "synthetic_test_inject",
            }
        )

    rows = targets if targets is not None else [
        t for t in load_collector_targets() if t.transport in ("mikrotik_rest", "routeros_cli")
    ]
    if not rows and not enrolled:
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
            "live_production_evidence": False,
        }

    workers = max_workers or int(os.environ.get("INFRAOPS_NETWORK_COLLECTOR_CONCURRENCY", "4") or 4)
    workers = max(1, min(16, workers))
    collected: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = []
        for target in rows:
            if target.transport == "mikrotik_rest":
                mt = mikrotik_transport_factory(target) if mikrotik_transport_factory else None
                futs.append(pool.submit(_collect_mikrotik_rest, target, transport=mt))
            else:
                futs.append(pool.submit(_collect_routeros_cli, target, dispatch=routeros_dispatch))
        for fut in as_completed(futs):
            collected.append(fut.result())

    entries: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    for block in collected:
        site = block.get("site")
        device_id = block.get("device_id")
        for arp in block.get("arp") or []:
            if not isinstance(arp, dict):
                continue
            entry = {
                "ip": arp.get("address") or arp.get("ip"),
                "mac": transport_normalize_mac(arp.get("mac-address") or arp.get("mac")),
                "interface": arp.get("interface"),
                "device_id": device_id,
                "site": site,
                "source": "arp",
                "link_class": "observed",
            }
            entries.append(entry)
            observations.append(entry)
        for neigh in block.get("lldp_neighbors") or []:
            if not isinstance(neigh, dict):
                continue
            observations.append(
                {
                    "identity": neigh.get("identity"),
                    "mac": transport_normalize_mac(neigh.get("mac-address") or neigh.get("mac")),
                    "interface": neigh.get("interface"),
                    "device_id": device_id,
                    "site": site,
                    "source": "lldp",
                    "discovered_by": neigh.get("discovered-by") or "lldp",
                    "link_class": "observed",
                }
            )
        for host in block.get("bridge_host") or []:
            if not isinstance(host, dict):
                continue
            observations.append(
                {
                    "mac": transport_normalize_mac(host.get("mac-address") or host.get("mac")),
                    "interface": host.get("on-interface") or host.get("interface"),
                    "bridge": host.get("bridge"),
                    "device_id": device_id,
                    "site": site,
                    "source": "bridge_host",
                    "link_class": "observed",
                }
            )
        # Topology CLI rows
        topo = block.get("topology") if isinstance(block.get("topology"), dict) else {}
        for kind, payload in topo.items():
            if not isinstance(payload, dict) or payload.get("status") != "observed":
                continue
            for row in payload.get("rows") or []:
                if not isinstance(row, dict):
                    continue
                observations.append(
                    {
                        **row,
                        "device_id": device_id,
                        "site": site,
                        "source": kind,
                        "link_class": "observed",
                    }
                )
                if kind == "arp":
                    entries.append(
                        {
                            "ip": row.get("address"),
                            "mac": transport_normalize_mac(row.get("mac-address")),
                            "interface": row.get("interface"),
                            "device_id": device_id,
                            "site": site,
                            "source": "arp",
                            "link_class": "observed",
                        }
                    )

    # BUG-FR-044: aggregate ARP/fleet status from the worst device, not the best.
    live = bool(collected) and all(_is_live_evidence(b) for b in collected)
    ranks = {_status_rank(str(b.get("status"))) for b in collected}
    worst = min(ranks) if ranks else 0
    status = {
        6: "verified",
        5: "ok",
        4: "reachable",
        3: "configured",
        2: "degraded",
        1: "unavailable",
        0: "not_configured",
    }.get(worst, "unavailable" if collected else "not_configured")
    stamp = time.time()
    for obs in observations:
        obs.setdefault("observed_at", stamp)
    identities = reconcile_identities(observations)
    site_info = reconcile_sites(observations, enrolled_sites=SITES)
    return {
        "ok": True,
        "collector": "arp",
        "status": status,
        "entries": entries,
        "observations": observations,
        "identities": identities,
        "device_results": collected,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "live_fleet": live,
        "live_production_evidence": live,
        "sites": site_info["sites"],
        "site_reconciliation": site_info,
        "observed_at": stamp,
    }


def discovery_live_collectors(
    *,
    snmp_enrolled: bool = False,
    arp_enrolled: bool = False,
    targets: list[CollectorTarget] | None = None,
    snmp_transport_factory: Callable | None = None,
    mikrotik_transport_factory: Callable | None = None,
    routeros_dispatch: Callable | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Merge SNMP + ARP/LLDP collectors with stale detection and link classes."""
    stamp = time.time() if now is None else float(now)
    all_targets = targets if targets is not None else load_collector_targets()
    snmp = collect_snmp_inventory(
        enrolled=snmp_enrolled or any(t.transport == "snmpv3" for t in all_targets),
        targets=[t for t in all_targets if t.transport == "snmpv3"] or None,
        snmp_transport_factory=snmp_transport_factory,
    )
    arp = collect_arp_table(
        enrolled=arp_enrolled
        or any(t.transport in ("mikrotik_rest", "routeros_cli") for t in all_targets),
        targets=[t for t in all_targets if t.transport in ("mikrotik_rest", "routeros_cli")] or None,
        mikrotik_transport_factory=mikrotik_transport_factory,
        routeros_dispatch=routeros_dispatch,
    )
    # Stale observation detection for live device results.
    stale = []
    for block in (snmp.get("devices") or []) + (arp.get("device_results") or []):
        if not isinstance(block, dict):
            continue
        observed_at = block.get("observed_at")
        stale_after = block.get("stale_after_seconds") or 300
        if type(observed_at) in (int, float) and stamp - float(observed_at) > float(stale_after):
            stale.append(
                {
                    "device_id": block.get("device_id"),
                    "collector": block.get("collector"),
                    "age_seconds": stamp - float(observed_at),
                }
            )
            block["status"] = "degraded"
            block["reason"] = "stale_observation"

    statuses = {snmp["status"], arp["status"]}
    snmp_live = _is_live_evidence(snmp)
    arp_live = _is_live_evidence(arp)
    if snmp_live or arp_live:
        if "unavailable" in statuses or "degraded" in statuses or "not_configured" in statuses:
            overall = "partial"
        else:
            overall = "ok"
    elif "injected" in statuses:
        overall = "injected"
    elif "configured" in statuses:
        overall = "configured"
    elif "enrolled_unverified" in statuses:
        overall = "enrolled_unverified"
    else:
        overall = "not_configured"

    invented = bool(snmp.get("invented_data") or arp.get("invented_data") or overall == "injected")
    return {
        "ok": True,
        "collector_status": overall,
        "live_collectors": {
            "snmp": {
                "status": snmp["status"],
                "reason": snmp.get("reason"),
                "device_count": len(snmp.get("devices") or []),
                "live_production_evidence": snmp_live,
            },
            "arp": {
                "status": arp["status"],
                "reason": arp.get("reason"),
                "entry_count": len(arp.get("entries") or []),
                "live_production_evidence": arp_live,
            },
        },
        "snmp": snmp,
        "arp": arp,
        "stale_observations": stale,
        "sites": sorted(SITES),
        "site_reconciliation": arp.get("site_reconciliation")
        or reconcile_sites(arp.get("observations") or [], enrolled_sites=SITES),
        "authority": "none",
        "invented_data": invented,
        "physical_writes": False,
        "live_production_evidence": bool(snmp_live or arp_live) and not invented,
        "observed_at": stamp,
        "observed_vs_inferred": {
            "observed": sum(
                1
                for o in (arp.get("observations") or [])
                if isinstance(o, dict) and o.get("link_class") == "observed"
            ),
            "inferred": sum(
                1
                for o in (arp.get("observations") or [])
                if isinstance(o, dict) and o.get("link_class") == "inferred"
            ),
        },
    }
