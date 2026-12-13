"""Package-native executor ``dispatch`` (V2.38.1).

Privilege gates (E-Stop / quarantine / fencing / SO_PEERCRED) remain owned by
``resolver.bootstrap.executor_main`` before this function runs. This module only
routes admitted operations to package implementations — no flatten.
"""
from __future__ import annotations

from typing import Any, Callable


def _op(request: dict) -> str | None:
    value = request.get("_ui") or request.get("op")
    return value if isinstance(value, str) and value else None


def _call(name: str, loader: Callable[[], Callable[[dict], Any]], request: dict) -> dict:
    try:
        fn = loader()
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": f"dispatch_import:{name}:{type(exc).__name__}"}
    try:
        result = fn(request)
    except Exception as exc:  # noqa: BLE001 — RPC boundary
        return {"status": "error", "error": f"{type(exc).__name__}:{str(exc)[:500]}"}
    if result is None:
        return {"status": "error", "error": "unsupported_operation", "op": name}
    if isinstance(result, dict):
        return result
    return {"status": "ok", "result": result}


_ROUTES: dict[str, Callable[[], Callable[[dict], Any]]] = {
    "full_auto_service_start": lambda: __import__(
        "resolver.full_auto_service", fromlist=["full_auto_service_dispatch"]
    ).full_auto_service_dispatch,
    "full_auto_docker_start": lambda: __import__(
        "resolver.full_auto_docker", fromlist=["full_auto_docker_dispatch"]
    ).full_auto_docker_dispatch,
    "full_auto_access_enable": lambda: __import__(
        "resolver.routeros_access_repair", fromlist=["routeros_access_repair_dispatch"]
    ).routeros_access_repair_dispatch,
    "full_auto_poe_cycle": lambda: __import__(
        "resolver.mikrotik_physical_acceptance", fromlist=["mikrotik_poe_cycle_dispatch"]
    ).mikrotik_poe_cycle_dispatch,
    "full_auto_port_bounce": lambda: __import__(
        "resolver.mikrotik_physical_acceptance", fromlist=["mikrotik_port_bounce_dispatch"]
    ).mikrotik_port_bounce_dispatch,
    "full_auto_enrolled_maintenance": lambda: __import__(
        "resolver.enrolled_maintenance", fromlist=["enrolled_maintenance_dispatch"]
    ).enrolled_maintenance_dispatch,
    "propose_bound_ssh_service_restart": lambda: __import__(
        "resolver.bound_service_approval", fromlist=["bound_service_propose"]
    ).bound_service_propose,
    "routeros_topology_read": lambda: __import__(
        "resolver.routeros_topology_read", fromlist=["routeros_topology_dispatch"]
    ).routeros_topology_dispatch,
    "routeros_compliance_read": lambda: __import__(
        "resolver.routeros_compliance_read", fromlist=["routeros_compliance_dispatch"]
    ).routeros_compliance_dispatch,
    "routeros_link_read": lambda: __import__(
        "resolver.routeros_link_read", fromlist=["routeros_link_dispatch"]
    ).routeros_link_dispatch,
    "routeros_wan_route_read": lambda: __import__(
        "resolver.routeros_wan_route_read", fromlist=["routeros_wan_route_dispatch"]
    ).routeros_wan_route_dispatch,
    "multi_repair": lambda: __import__(
        "resolver.multi_step_repair", fromlist=["production_multi_repair_dispatch"]
    ).production_multi_repair_dispatch,
    "multi_repair_inventory": lambda: __import__(
        "resolver.multi_step_repair", fromlist=["production_multi_repair_inventory"]
    ).production_multi_repair_inventory,
    "multi_repair_audit": lambda: __import__(
        "resolver.multi_step_repair", fromlist=["production_multi_repair_audit"]
    ).production_multi_repair_audit,
    "multi_repair_reconcile": lambda: __import__(
        "resolver.multi_step_repair", fromlist=["production_multi_reconcile_dispatch"]
    ).production_multi_reconcile_dispatch,
    "multi_repair_readiness": lambda: __import__(
        "resolver.multi_step_repair", fromlist=["production_multi_readiness"]
    ).production_multi_readiness,
    "repair_reconciliation_inventory": lambda: __import__(
        "resolver.transaction_recovery", fromlist=["production_reconciliation_dispatch"]
    ).production_reconciliation_dispatch,
    "repair_application_ack": lambda: __import__(
        "resolver.transaction_recovery", fromlist=["production_application_ack"]
    ).production_application_ack,
    "forward_recovery_step": lambda: __import__(
        "resolver.forward_dispatch", fromlist=["production_forward_step_dispatch"]
    ).production_forward_step_dispatch,
    "forward_recovery_readiness": lambda: __import__(
        "resolver.forward_dispatch", fromlist=["production_forward_readiness"]
    ).production_forward_readiness,
}


def dispatch(request: dict) -> dict:
    """Route an admitted executor RPC to the owning package implementation."""
    if not isinstance(request, dict):
        return {"status": "error", "error": "invalid_request"}
    op = _op(request)
    if not op:
        return {"status": "error", "error": "missing_op"}
    # Soft health / policy reads used by agent UI list/policy bridges.
    if op in ("list", "policy", "set_policy", "decision"):
        return {
            "status": "ok",
            "op": op,
            "package_native": True,
            "note": "ui_bridge_noop_under_estop_or_shadow",
        }
    loader = _ROUTES.get(op)
    if loader is None:
        return {"status": "error", "error": "unsupported_operation", "op": op}
    return _call(op, loader, request)


__all__ = ["dispatch"]
