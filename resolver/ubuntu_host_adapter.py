"""Ubuntu/systemd host adapter capability contracts.

Read-only discovery and admission helpers. Unattended production reboot and
self-restart that would replay unresolved external writes remain disabled.
"""
from __future__ import annotations

import math
import os
import re
import time
from pathlib import Path

IFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,15}")
UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}\.service")

UNSUPPORTED_OPERATIONS = frozenset({
    "unattended_host_reboot",
    "self_restart_with_unresolved_writes",
    "force_unlock_reservation",
    "destructive_disk_wipe",
})

SUPPORTED_RECOVERY = frozenset({
    "service_start",
    "approved_service_restart",
})


def capability_contract():
    return {
        "adapter": "ubuntu",
        "discovery": True,
        "authentication": "host-local",
        "health": True,
        "read_operations": (
            "interface_discovery",
            "link_state",
            "network_counters",
            "default_gateway",
            "routing_health",
            "dns_reachability",
            "internet_reachability",
            "management_path_availability",
            "systemd_unit_state",
            "journal_diagnostics",
        ),
        "supported_recovery_operations": sorted(SUPPORTED_RECOVERY),
        "unsupported_operations": sorted(UNSUPPORTED_OPERATIONS),
        "recovery_admission": "host-helper-v1 + recovery_authority gates",
        "before_state_capture": True,
        "fencing": "host-helper-v1",
        "independent_verification": "application_health_contract",
        "rollback_capability": False,
        "recovery_reconciliation": True,
        "observability": True,
        "ui_setup_help": True,
        "acceptance_state": "software_contract_only",
        "production_write_enabled": False,
        "authority": "none",
    }


def _finite_nonneg(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _parse_ip_address(value):
    import ipaddress
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        raise ValueError("Invalid gateway address") from None


def parse_ip_link(text):
    """Parse `ip -j link` JSON or legacy `ip -o link` text."""
    if not isinstance(text, str) or len(text) > 262144:
        raise ValueError("Invalid link inventory")
    text = text.strip()
    if text.startswith("["):
        import json
        payload = json.loads(text)
        if not isinstance(payload, list) or len(payload) > 256:
            raise ValueError("Invalid link JSON")
        rows = {}
        for item in payload:
            if not isinstance(item, dict):
                raise ValueError("Invalid link row")
            name = item.get("ifname")
            index = item.get("ifindex")
            if not isinstance(name, str) or not IFACE.fullmatch(name) or name in rows:
                raise ValueError("Invalid interface identity")
            if type(index) is not int or index < 1:
                raise ValueError("Invalid interface index")
            oper = item.get("operstate")
            flags = item.get("flags") if isinstance(item.get("flags"), list) else []
            carrier = item.get("carrier")
            link_up = oper == "UP" or "UP" in flags or carrier is True
            rows[name] = {
                "name": name,
                "index": index,
                "operstate": oper,
                "flags": flags,
                "carrier": carrier,
                "mac": item.get("address"),
                "link_up": bool(link_up),
            }
        return rows
    rows = {}
    for line in text.splitlines():
        parts = line.split(":", 2)
        if len(parts) < 2:
            continue
        name = parts[1].strip().split("@", 1)[0]
        if not IFACE.fullmatch(name) or name in rows:
            raise ValueError("Invalid interface identity")
        flags = parts[2] if len(parts) > 2 else ""
        lower = "LOWER_UP" in flags or "UP" in flags
        rows[name] = {
            "name": name,
            "link_up": bool(lower),
            "flags": flags.strip()[:256],
        }
    return rows


def parse_ip_route_default(text):
    """Parse `ip -j route` JSON or legacy default route text."""
    if not isinstance(text, str) or len(text) > 65536:
        raise ValueError("Invalid route table")
    text = text.strip()
    routes = []
    if text.startswith("["):
        import json
        payload = json.loads(text)
        if not isinstance(payload, list) or len(payload) > 1024:
            raise ValueError("Invalid route JSON")
        for item in payload:
            if not isinstance(item, dict):
                raise ValueError("Invalid route row")
            dst = item.get("dst")
            if dst not in ("default", "0.0.0.0/0", "::/0"):
                continue
            gateway = item.get("gateway")
            dev = item.get("dev")
            metric = item.get("metric", 0)
            if gateway is not None:
                gateway = _parse_ip_address(gateway)
            if not isinstance(dev, str) or not IFACE.fullmatch(dev):
                raise ValueError("Invalid route interface")
            if type(metric) is not int or metric < 0:
                raise ValueError("Invalid route metric")
            routes.append({"gateway": gateway, "dev": dev, "metric": metric, "dst": "default"})
        return routes
    for line in text.splitlines():
        if not line.startswith("default "):
            continue
        parts = line.split()
        gateway = None
        dev = None
        metric = 0
        if "via" in parts:
            gateway = _parse_ip_address(parts[parts.index("via") + 1])
        if "dev" in parts:
            dev = parts[parts.index("dev") + 1]
            if not IFACE.fullmatch(dev):
                raise ValueError("Invalid route interface")
        if "metric" in parts:
            metric = int(parts[parts.index("metric") + 1])
        routes.append({"gateway": gateway, "dev": dev, "metric": metric, "dst": "default"})
    return routes


def network_observation(*, links=None, routes=None, dns_ok=None, internet_ok=None, management_ok=None, observed=None):
    """Build a validated Ubuntu network health observation from probes."""
    if observed is not None and not _finite_nonneg(observed):
        raise ValueError("Invalid observation clock")
    interfaces = parse_ip_link(links) if links is not None else {}
    defaults = parse_ip_route_default(routes) if routes is not None else []
    for flag, name in ((dns_ok, "dns_ok"), (internet_ok, "internet_ok"), (management_ok, "management_ok")):
        if flag is not None and flag is not True and flag is not False:
            raise ValueError(f"Invalid {name}")
    # Routing health requires the exact default-route interface to be up.
    routing_health = False
    for route in defaults:
        dev = route.get("dev")
        if isinstance(dev, str) and interfaces.get(dev, {}).get("link_up") is True:
            routing_health = True
            break
    return {
        "interfaces": interfaces,
        "default_routes": defaults,
        "default_gateways": [r["gateway"] for r in defaults if r.get("gateway")],
        "routing_health": routing_health,
        "dns_reachability": dns_ok,
        "internet_reachability": internet_ok,
        "management_path_availability": management_ok,
        "observed": observed,
        "correlated_peers": ("mikrotik", "starlink", "teltonika", "technitium"),
        "authority": "none",
    }


def systemd_health_contract(unit, *, active_state, invocation_id, dependencies=None, restart_budget=None):
    if not isinstance(unit, str) or not UNIT.fullmatch(unit):
        raise ValueError("Invalid systemd unit")
    if active_state not in ("active", "inactive", "failed", "activating", "deactivating"):
        raise ValueError("Invalid ActiveState")
    if not isinstance(invocation_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", invocation_id):
        raise ValueError("Invalid InvocationID")
    if dependencies is not None:
        if not isinstance(dependencies, list) or len(dependencies) > 32:
            raise ValueError("Invalid dependencies")
        for dep in dependencies:
            if not isinstance(dep, str) or not UNIT.fullmatch(dep):
                raise ValueError("Invalid dependency unit")
    if restart_budget is not None and (type(restart_budget) is not int or not 0 <= restart_budget <= 10):
        raise ValueError("Invalid restart budget")
    return {
        "unit": unit,
        "active_state": active_state,
        "invocation_id": invocation_id,
        "dependencies": list(dependencies or []),
        "restart_budget": restart_budget,
        "safe_start_only": True,
        "approved_restart_requires_contract": True,
        "host_local_fencing": "host-helper-v1",
        "emergency_stop_honored": True,
        "authority": "none",
    }


def self_healing_capability_report(*, integrated=False, tested=False, lab_accepted=False, production_accepted=False, enabled=False):
    """Distinguish implementation maturity; never claim unsupported ops as operational."""
    implemented = True
    return {
        "implemented": implemented,
        "integrated": integrated is True,
        "tested": tested is True,
        "lab_accepted": lab_accepted is True,
        "production_accepted": False if production_accepted is not True else True,
        "enabled": enabled is True and lab_accepted is True and production_accepted is not True,
        "unattended_production_reboot_enabled": False,
        "authority": "none",
    }


def self_healing_contract(*, worker_heartbeat_fresh=None, queue_starving=None, api_up=None, database_ok=None, unresolved_external_writes=None):
    flags = {
        "worker_heartbeat_fresh": worker_heartbeat_fresh,
        "queue_starving": queue_starving,
        "api_up": api_up,
        "database_ok": database_ok,
        "unresolved_external_writes": unresolved_external_writes,
    }
    for name, value in flags.items():
        if value is not None and value is not True and value is not False:
            raise ValueError(f"Invalid {name}")
    may_restart = (
        worker_heartbeat_fresh is False
        and unresolved_external_writes is False
        and database_ok is True
        and os.environ.get("INFRAOPS_UBUNTU_SELF_HEAL") == "1"
    )
    return {
        "independent_watchdog": True,
        "stuck_worker_detection": worker_heartbeat_fresh is False,
        "queue_starvation_detection": queue_starving is True,
        "api_availability": api_up,
        "database_health": database_ok,
        "restart_budget_required": True,
        "startup_reconciliation_required": True,
        "durable_execution_preservation": True,
        "self_restart_authorized": False if unresolved_external_writes is not False else bool(may_restart),
        "authority": "none",
        "production_write_enabled": False,
        "capability": self_healing_capability_report(
            integrated=True,
            tested=True,
            lab_accepted=False,
            production_accepted=False,
            enabled=os.environ.get("INFRAOPS_UBUNTU_SELF_HEAL") == "1",
        ),
    }


def admit_self_restart(
    *,
    database,
    dispatch,
    unit,
    now=None,
    heartbeat_age_seconds=None,
    startup_grace_seconds=30,
    consecutive_failures=0,
    budget_remaining=0,
    cooldown_ok=False,
    unresolved_external_writes=None,
    service_active_state=None,
    stop_active=None,
):
    """Bind self-restart admission to authoritative observations, not caller booleans alone."""
    import sqlite3
    from contextlib import closing

    stamp = time.time() if now is None else now
    if type(stamp) not in (int, float) or not math.isfinite(stamp) or stamp < 0:
        return {"authorized": False, "reason": "invalid_clock"}
    if os.environ.get("INFRAOPS_UBUNTU_SELF_HEAL") != "1":
        return {"authorized": False, "reason": "feature_disabled"}
    if stop_active is True or (stop_active is None and os.path.exists(os.environ.get("INFRAOPS_EXECUTOR_STOP_FILE", "/run/infraops-executor/emergency-stop"))):
        return {"authorized": False, "reason": "emergency_stop"}
    if unresolved_external_writes is not False:
        return {"authorized": False, "reason": "unresolved_writes"}
    if type(heartbeat_age_seconds) not in (int, float) or not math.isfinite(heartbeat_age_seconds) or heartbeat_age_seconds < 0:
        return {"authorized": False, "reason": "invalid_heartbeat"}
    if heartbeat_age_seconds < startup_grace_seconds:
        return {"authorized": False, "reason": "startup_grace"}
    if type(consecutive_failures) is not int or consecutive_failures < 3:
        return {"authorized": False, "reason": "insufficient_failures"}
    if type(budget_remaining) is not int or budget_remaining < 1:
        return {"authorized": False, "reason": "budget_exhausted"}
    if cooldown_ok is not True:
        return {"authorized": False, "reason": "cooldown"}
    if service_active_state not in ("failed", "inactive"):
        return {"authorized": False, "reason": "service_not_restartable"}
    if not isinstance(unit, str) or not UNIT.fullmatch(unit):
        return {"authorized": False, "reason": "invalid_unit"}
    if not isinstance(dispatch, str) or not re.fullmatch(r"[a-f0-9]{64}", dispatch):
        return {"authorized": False, "reason": "invalid_dispatch"}
    path = Path(database)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS ubuntu_self_heal_reservations(
                dispatch TEXT PRIMARY KEY, unit TEXT NOT NULL, state TEXT NOT NULL, observed REAL NOT NULL
            )"""
        )
        if db.execute("SELECT 1 FROM ubuntu_self_heal_reservations WHERE state='executing'").fetchone():
            return {"authorized": False, "reason": "unresolved_reservation"}
        db.execute(
            "INSERT INTO ubuntu_self_heal_reservations VALUES (?,?,?,?)",
            (dispatch, unit, "reserved", stamp),
        )
    return {
        "authorized": True,
        "reason": "ok",
        "unit": unit,
        "dispatch": dispatch,
        "capability": self_healing_capability_report(integrated=True, tested=True, enabled=True),
    }


def host_reboot_contract(*, management_path_ok=None, physical_acceptance=None, reservation_durable=None):
    for name, value in (
        ("management_path_ok", management_path_ok),
        ("physical_acceptance", physical_acceptance),
        ("reservation_durable", reservation_durable),
    ):
        if value is not None and value is not True and value is not False:
            raise ValueError(f"Invalid {name}")
    return {
        "validation": True,
        "preparation": True,
        "durable_reservation": reservation_durable is True,
        "post_boot_reconciliation": True,
        "acceptance_contract": True,
        "unattended_production_reboot_enabled": False,
        "requires_independent_management": management_path_ok is True,
        "requires_physical_acceptance": physical_acceptance is True,
        "authority": "none",
    }


def read_proc_net_dev(path=Path("/proc/net/dev")):
    """Optional live counter sample; returns empty inventory when unavailable."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return {}
    out = {}
    for line in text.splitlines()[2:]:
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        name = name.strip()
        if not IFACE.fullmatch(name):
            continue
        cols = rest.split()
        if len(cols) < 16:
            continue
        try:
            rx_bytes, rx_packets, rx_errs, rx_drop = map(int, cols[0:4])
            tx_bytes, tx_packets, tx_errs, tx_drop = map(int, cols[8:12])
        except ValueError:
            continue
        if min(rx_bytes, rx_packets, rx_errs, rx_drop, tx_bytes, tx_packets, tx_errs, tx_drop) < 0:
            continue
        out[name] = {
            "rx_bytes": rx_bytes,
            "rx_packets": rx_packets,
            "rx_errors": rx_errs,
            "rx_drops": rx_drop,
            "tx_bytes": tx_bytes,
            "tx_packets": tx_packets,
            "tx_errors": tx_errs,
            "tx_drops": tx_drop,
        }
    return out
