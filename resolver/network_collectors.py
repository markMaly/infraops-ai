"""Production-capable read-only network discovery collectors (RC-01 / RC-02).

SNMPv3 (authPriv), MikroTik RouterOS REST (ARP/LLDP/bridge-host/interfaces),
and RouterOS CLI topology reuse. TEST_INJECT is hermetic-only and rejected in
production. Simulated results are never marked as live production evidence.
"""
from __future__ import annotations

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from resolver.network_protocol_transports import (
    CollectorTarget,
    MikrotikRestCredentials,
    MikrotikRestTransport,
    RouterOsCliTransport,
    SnmpV3Credentials,
    TransportError,
    UdpSnmpV3Transport,
    normalize_mac,
    reconcile_identities,
)
from resolver.worker_inputs import deployment_is_production, test_inject_enabled

# IF-MIB / LLDP-ish OIDs used by the SNMPv3 profile.
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_IF_TABLE = "1.3.6.1.2.1.2.2.1"
OID_LLDP_REM = "1.0.8802.1.1.2.1.4.1.1"

SITES = frozenset({"bernolakovo", "malachov"})


def _env_json(name: str, default: Any) -> Any:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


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
    out = dict(payload)
    out["_provenance"] = "synthetic_test_inject"
    out["live_production_evidence"] = False
    return out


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
            rest = MikrotikRestCredentials(
                origin=str(r.get("origin") or ""),
                username=str(r.get("username") or ""),
                password=str(r.get("password") or ""),
                timeout_seconds=float(r.get("timeout_seconds") or 5.0),
            )
        if transport == "snmpv3" and isinstance(row.get("snmp"), dict):
            s = row["snmp"]
            auth = s.get("auth_key") or s.get("auth_key_b64")
            priv = s.get("priv_key") or s.get("priv_key_b64")
            if isinstance(auth, str) and isinstance(priv, str):
                import base64

                try:
                    auth_b = base64.b64decode(auth) if "auth_key_b64" in s or len(auth) > 32 else auth.encode()
                    priv_b = base64.b64decode(priv) if "priv_key_b64" in s or len(priv) > 32 else priv.encode()
                except Exception:
                    continue
                snmp = SnmpV3Credentials(
                    user=str(s.get("user") or "infraops"),
                    auth_key=auth_b[:32].ljust(32, b"\0"),
                    priv_key=priv_b[:32].ljust(32, b"\0"),
                )
        targets.append(
            CollectorTarget(
                device_id=device_id,
                site=site,
                role=str(row.get("role") or "switch"),
                transport=transport,
                rest=rest,
                snmp=snmp,
                host=str(row.get("host") or "") or None,
                port=int(row["port"]) if str(row.get("port") or "").isdigit() else None,
                poll_interval_seconds=float(row.get("poll_interval_seconds") or 60.0),
                stale_after_seconds=float(row.get("stale_after_seconds") or 300.0),
            )
        )
    return targets


def _collect_snmp_target(target: CollectorTarget, *, transport: Any | None = None) -> dict[str, Any]:
    now = time.time()
    if transport is None:
        if not target.snmp or not target.host or not target.port:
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
        transport = UdpSnmpV3Transport(
            host=target.host,
            port=int(target.port),
            creds=target.snmp,
            timeout_seconds=min(10.0, max(1.0, target.poll_interval_seconds / 4)),
        )
    try:
        payload = transport.get(
            [
                OID_SYS_NAME,
                f"{OID_IF_TABLE}.2",  # ifDescr subtree marker
                f"{OID_IF_TABLE}.5",  # ifSpeed
                f"{OID_IF_TABLE}.8",  # ifOperStatus
                f"{OID_IF_TABLE}.14",  # ifInErrors
                f"{OID_IF_TABLE}.20",  # ifOutErrors
                f"{OID_IF_TABLE}.13",  # ifInDiscards
                f"{OID_IF_TABLE}.19",  # ifOutDiscards
                OID_LLDP_REM,
            ]
        )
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
    values = payload.get("values") if isinstance(payload, dict) else {}
    if not isinstance(values, dict):
        values = {}
    interfaces = values.get("interfaces") if isinstance(values.get("interfaces"), list) else []
    lldp = values.get("lldp") if isinstance(values.get("lldp"), list) else []
    sys_name = values.get(OID_SYS_NAME) or values.get("sysName")
    return {
        "ok": True,
        "collector": "snmpv3",
        "device_id": target.device_id,
        "site": target.site,
        "status": "verified" if sys_name or interfaces or lldp else "reachable",
        "sysName": sys_name,
        "interfaces": interfaces,
        "lldp_neighbors": lldp,
        "values": values,
        "live_production_evidence": True,
        "authority": "none",
        "physical_writes": False,
        "observed_at": now,
        "stale_after_seconds": target.stale_after_seconds,
        "link_class": "observed",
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
    if_stats = []
    for row in interfaces + ethernet:
        if not isinstance(row, dict):
            continue
        if_stats.append(
            {
                "name": row.get("name") or row.get(".id"),
                "type": row.get("type"),
                "running": row.get("running"),
                "disabled": row.get("disabled"),
                "speed": row.get("speed") or row.get("actual-mtu"),
                "rx_error": row.get("rx-error") or row.get("rx-error"),
                "tx_error": row.get("tx-error"),
                "rx_drop": row.get("rx-drop"),
                "tx_drop": row.get("tx-drop"),
                "sfp": row.get("sfp-vendor-name") or row.get("sfp"),
                "link_class": "observed",
            }
        )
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
        "live_production_evidence": True,
        "authority": "none",
        "physical_writes": False,
        "observed_at": now,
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
            "reason": "routeros_cli_dispatch_unavailable",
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
            "reason": "zyxel_adapter_unavailable",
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
    live = bool(snap.get("live_production_evidence") is True or status in ("verified", "ok", "observed"))
    return {
        "ok": True,
        "collector": "zyxel_nebula",
        "device_id": target.device_id,
        "site": target.site,
        "status": "verified" if live else status if status != "not_configured" else "configured",
        "snapshot": snap,
        "live_production_evidence": live and not bool(snap.get("invented_data")),
        "authority": "none",
        "physical_writes": False,
        "observed_at": now,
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
        return {
            "ok": True,
            "collector": "snmp",
            "status": "injected",
            "devices": devices,
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
            "live_fleet": False,
            "live_production_evidence": False,
            "source": "TEST_INJECT_SNMP",
            "_provenance": "synthetic_test_inject",
        }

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
    statuses = {_status_rank(str(d.get("status"))) for d in devices}
    best = max(statuses) if statuses else 0
    status_name = {
        6: "verified",
        5: "ok",
        4: "reachable",
        3: "configured",
        2: "degraded",
        1: "unavailable",
        0: "not_configured",
    }.get(best, "unavailable")
    live = any(d.get("live_production_evidence") is True for d in devices)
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
        return {
            "ok": True,
            "collector": "arp",
            "status": "injected",
            "entries": entries,
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
            "live_fleet": False,
            "live_production_evidence": False,
            "source": "TEST_INJECT_ARP",
            "_provenance": "synthetic_test_inject",
        }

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
                "mac": normalize_mac(arp.get("mac-address") or arp.get("mac")),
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
                    "mac": normalize_mac(neigh.get("mac-address") or neigh.get("mac")),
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
                    "mac": normalize_mac(host.get("mac-address") or host.get("mac")),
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
                            "mac": normalize_mac(row.get("mac-address")),
                            "interface": row.get("interface"),
                            "device_id": device_id,
                            "site": site,
                            "source": "arp",
                            "link_class": "observed",
                        }
                    )

    live = any(b.get("live_production_evidence") is True for b in collected)
    statuses = [str(b.get("status")) for b in collected]
    if any(s == "verified" for s in statuses):
        status = "verified"
    elif any(s in ("ok", "reachable") for s in statuses):
        status = "ok"
    elif any(s == "degraded" for s in statuses):
        status = "degraded"
    elif collected:
        status = "unavailable"
    else:
        status = "not_configured"
    return {
        "ok": True,
        "collector": "arp",
        "status": status,
        "entries": entries,
        "observations": observations,
        "identities": reconcile_identities(observations),
        "device_results": collected,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "live_fleet": live,
        "live_production_evidence": live,
        "sites": sorted({str(b.get("site")) for b in collected if b.get("site")}),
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
    if snmp.get("live_production_evidence") or arp.get("live_production_evidence"):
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

    return {
        "ok": True,
        "collector_status": overall,
        "live_collectors": {
            "snmp": {
                "status": snmp["status"],
                "reason": snmp.get("reason"),
                "device_count": len(snmp.get("devices") or []),
                "live_production_evidence": snmp.get("live_production_evidence") is True,
            },
            "arp": {
                "status": arp["status"],
                "reason": arp.get("reason"),
                "entry_count": len(arp.get("entries") or []),
                "live_production_evidence": arp.get("live_production_evidence") is True,
            },
        },
        "snmp": snmp,
        "arp": arp,
        "stale_observations": stale,
        "sites": sorted(SITES),
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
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
