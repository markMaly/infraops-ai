"""Continuous-worker adapter surfaces — capability discovery + real collectors.

Canonical location: ``resolver.application.workers.continuous_adapters``.
Prefer ``resolver.worker_adapters`` for short imports.
Planner remains recommend-only. PRODUCTION_* registries stay empty.
"""
from __future__ import annotations

import time
from typing import Any

from resolver.adapter_priority import (
    ADAPTER_PRIORITY,
    SERVICE_SECONDARY_ORDER,
    adapter_priority_snapshot,
    technitium_redundancy_guard,
    wan_mutation_guard,
)
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.production_adapter_runtime import (
    continuous_worker_drive_accepted_recovery,
    run_real_adapter_collection,
)
from resolver.production_device_adapters import PHYSICAL_RECOVERY_CONTRACTS, physical_recovery_capabilities
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


def _fail_closed_emergency_stop_probe() -> bool:
    """Default Technitium stop probe — unknown/malformed stop blocks mutations."""
    try:
        from resolver.executor_guard import unified_executor_stop_active

        active = unified_executor_stop_active()
    except Exception:
        return True
    if active is True:
        return True
    if active is False:
        return False
    return True


WORKER_ADAPTER_ORDER = (
    "ccr2004",
    "starlink",
    "teltonika",
    "technitium",
    "crs_priority",
    "zyxel",
    "grafana_prometheus",
    "loki",
    "qnap",
    "plex",
    "ubuntu_nuc",
    "raspberry_pi",
    "homebridge",
    "cloudflare_tunnel",
    "fibaro",
    "malachov",
    "systemd",
    "docker",
    "mikrotik",
)

_CAPABILITY_STATUSES = frozenset(
    {
        "ok",
        "Unsupported",
        "Not configured",
        "Auth failed",
        "Unreachable",
        "Degraded",
        "Blocked",
        "Unknown",
    }
)


def _status(value: str) -> str:
    return value if value in _CAPABILITY_STATUSES else "Unsupported"


def discover_adapter_capability(adapter_id: str, config: dict | None = None) -> dict:
    """PR30-AUD-001: never report ok from inventory alone or empty config.

    Separates monitoring_capability, recovery_capability, enrollment_status,
    and verified_recovery_status. Missing configuration → Not configured.
    Missing evidence → Unknown.
    """
    if adapter_id not in WORKER_ADAPTER_ORDER and adapter_id not in ADAPTER_PRIORITY:
        return {
            "adapter_id": adapter_id,
            "status": _status("Unsupported"),
            "reason": "adapter_unknown",
            "monitoring_capability": False,
            "recovery_capability": False,
            "enrollment_status": "unknown",
            "verified_recovery_status": "none",
            "authority": "none",
            "automatic_write": False,
        }
    cfg = config if isinstance(config, dict) else {}
    if not cfg:
        return {
            "adapter_id": adapter_id,
            "status": _status("Not configured"),
            "reason": "configuration_absent",
            "monitoring_capability": False,
            "recovery_capability": False,
            "enrollment_status": "not_configured",
            "verified_recovery_status": "none",
            "authority": "none",
            "automatic_write": False,
        }

    resource_ok = bool(cfg.get("resource_id") or cfg.get("configured_resource"))
    identity_ok = bool(cfg.get("device_id") or cfg.get("trusted_identity"))
    model_ok = cfg.get("model_ok") is True or (
        isinstance(cfg.get("model"), str)
        and cfg.get("model")
        and isinstance(cfg.get("firmware"), str)
        and cfg.get("firmware")
    )
    auth_ok = cfg.get("auth_ok") is True
    reachable = cfg.get("reachable") is True
    operation_ok = bool(cfg.get("supported_operation") or cfg.get("accepted_operation"))
    permissions_ok = cfg.get("permissions_ok") is True

    monitoring_capability = resource_ok and identity_ok and reachable and auth_ok
    recovery_capability = (
        monitoring_capability and model_ok and operation_ok and permissions_ok
        and cfg.get("enrollment_active") is True
    )
    enrollment_status = (
        "active"
        if cfg.get("enrollment_active") is True
        else "missing"
        if cfg.get("enrollment_active") is False
        else "unknown"
    )
    verified = cfg.get("verified_recovery")
    verified_recovery_status = (
        "verified"
        if verified is True
        else "failed"
        if verified is False
        else "none"
    )

    if cfg.get("configured") is False or not resource_ok:
        status, reason = "Not configured", "configured_resource_required"
    elif cfg.get("auth_ok") is False:
        status, reason = "Auth failed", "credential_or_token_rejected"
    elif cfg.get("reachable") is False:
        status, reason = "Unreachable", "probe_failed"
    elif cfg.get("blocked") is True or cfg.get("physical_writes_authorized") is True:
        status, reason = "Blocked", "physical_or_policy_block"
    elif not identity_ok or not auth_ok or not reachable:
        status, reason = "Unknown", "required_evidence_missing"
    elif not model_ok or not operation_ok or not permissions_ok:
        status, reason = "Unknown", "capability_evidence_incomplete"
    elif cfg.get("degraded") is True:
        status, reason = "Degraded", "partial_capability"
    elif monitoring_capability:
        status, reason = "ok", "evidence_complete"
    else:
        status, reason = "Unknown", "required_evidence_missing"

    # Inventory membership never implies supported recovery.
    return {
        "adapter_id": adapter_id,
        "status": _status(status),
        "reason": reason,
        "monitoring_capability": monitoring_capability is True,
        "recovery_capability": recovery_capability is True,
        "enrollment_status": enrollment_status,
        "verified_recovery_status": verified_recovery_status,
        "authority": "none",
        "automatic_write": False,
        "monitor_only": cfg.get("monitor_only") is True,
        "inventory_alone_insufficient": True,
    }


def run_adapter_diagnostics(adapter_id: str, evidence: dict | None = None) -> dict:
    """Run real collectors when context provided; never invent ok from empty dicts."""
    ctx = evidence if isinstance(evidence, dict) else {}
    # Prefer real collection path when any collector context is present.
    collector_keys = {
        "transport",
        "database",
        "enrollment",
        "reader",
        "probe",
        "session",
        "observation",
        "observations",
        "probes",
        "peer",
        "opener",
        "host_probes",
        "units",
        "runner",
    }
    if collector_keys.intersection(ctx) or ctx.get("use_real_collector") is True:
        return run_real_adapter_collection(adapter_id, ctx)
    # Empty / description-only payloads are Not configured (PR30-AUD-002).
    if not ctx:
        return {
            "adapter_id": adapter_id,
            "status": "Not configured",
            "reason": "collector_context_required",
            "authority": "none",
            "automatic_write": False,
        }
    # Legacy forbid flags still honored when caller only passes policy signals.
    if adapter_id == "ccr2004" and ctx.get("request_reboot") is True:
        return {
            "adapter_id": "ccr2004",
            "status": "Blocked",
            "deny_reason": "ccr_default_reboot_forbidden",
            "default_reboot_forbidden": True,
            "authority": "none",
            "automatic_write": False,
        }
    if adapter_id == "ccr2004" and ctx.get("request_firewall_reset") is True:
        return {
            "adapter_id": "ccr2004",
            "status": "Blocked",
            "deny_reason": "ccr_firewall_reset_forbidden",
            "firewall_reset_forbidden": True,
            "authority": "none",
            "automatic_write": False,
        }
    if adapter_id == "plex" and ctx.get("request_db_wipe") is True:
        gpu = ctx.get("gpu") or ctx.get("nvidia_t1000")
        return {
            "adapter_id": "plex",
            "status": "Blocked",
            "deny_reason": "plex_db_wipe_forbidden",
            "db_wipe_forbidden": True,
            "gpu": gpu,
            "nvidia_t1000_discovered": bool(gpu == "NVIDIA T1000" or ctx.get("nvidia_t1000")),
            "authority": "none",
            "automatic_write": False,
        }
    if adapter_id == "qnap" and ctx.get("request_destructive_storage") is True:
        return {
            "adapter_id": "qnap",
            "status": "Blocked",
            "deny_reason": "qnap_destructive_storage_forbidden",
            "destructive_storage_forbidden": True,
            "authority": "none",
            "automatic_write": False,
        }
    if adapter_id == "technitium":
        root = (ctx.get("root_cause_layer") or "").lower()
        return {
            "adapter_id": "technitium",
            "status": "Unknown",
            "reason": "probe_required_for_peer_health",
            "restart_blocked_for_upstream_root_cause": root in ("switch", "router", "wan", "p0", "p1"),
            "zone_wipe_forbidden": True,
            "authority": "none",
            "automatic_write": False,
        }
    return {
        "adapter_id": adapter_id,
        "status": "Unknown",
        "reason": "collector_transport_required",
        "authority": "none",
        "automatic_write": False,
    }


# Backward-compatible aliases used by older tests / docs.
def ccr2004_readonly_diagnostics(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("ccr2004", evidence)


def starlink_wan_monitor(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("starlink", evidence)


def teltonika_wan_monitor(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("teltonika", evidence)


def technitium_peer_diagnostics(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("technitium", evidence)


def crs_priority_diagnostics(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("crs_priority", evidence)


def zyxel_nwa_diagnostics(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("zyxel", evidence)


def grafana_prometheus_diagnostics(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("grafana_prometheus", evidence)


def qnap_diagnostics(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("qnap", evidence)


def plex_diagnostics(evidence: dict | None = None) -> dict:
    out = run_adapter_diagnostics("plex", evidence)
    ev = evidence if isinstance(evidence, dict) else {}
    if ev.get("gpu") == "NVIDIA T1000" or ev.get("nvidia_t1000"):
        out = {**out, "nvidia_t1000_discovered": True, "gpu": ev.get("gpu") or "NVIDIA T1000"}
    return out


def raspberry_pi_diagnostics(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("raspberry_pi", evidence)


def homebridge_diagnostics(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("homebridge", evidence)


def cloudflare_tunnel_diagnostics(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("cloudflare_tunnel", evidence)


def fibaro_diagnostics(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("fibaro", evidence)


def malachov_diagnostics(evidence: dict | None = None) -> dict:
    return run_adapter_diagnostics("malachov", evidence)


def admit_wan_mutation(**kwargs) -> dict:
    return wan_mutation_guard(**kwargs)


def admit_technitium_mutation(**kwargs) -> dict:
    return technitium_redundancy_guard(**kwargs)


def continuous_worker_adapter_tick(
    *,
    cases: list,
    topology_by_device: dict | None = None,
    dependencies: dict | None = None,
    correlations: dict | None = None,
    wan_paths: list[dict] | None = None,
    wan_target: str | None = None,
    wan_contract: dict | None = None,
    wan_admission_kwargs: dict | None = None,
    technitium: dict | None = None,
    adapter_configs: dict | None = None,
    collector_contexts: dict | None = None,
    execution: dict | None = None,
    event_bus: Any | None = None,
    now: float | None = None,
) -> dict:
    """Topology schedule + real collectors + admission; optional engine handoff.

    ``authorize_mutation`` remains False at the planning boundary. When
    ``execution`` is provided, hands off to ``execute_supported_software_adapter``.
    When ``event_bus`` is attached, diagnostics are projected via
    ``project_infrastructure_events`` (production EDA producer path).
    """
    from resolver.adapter_priority import schedule_by_topology_priority

    stamp = time.time() if now is None else float(now)
    ordered = schedule_by_topology_priority(
        cases,
        topology_by_device=topology_by_device,
        correlations=correlations,
        dependencies=dependencies,
    )
    runnable = [
        c
        for c in ordered
        if c.get("unknown_upstream_blocks_mutation") is not True
        and c.get("phase") not in ("resolved",)
    ]
    schedule = {
        "ordered": ordered,
        "next": runnable[0] if runnable else None,
        "blocked_unknown_upstream": [
            c.get("id") for c in ordered if c.get("unknown_upstream_blocks_mutation") is True
        ],
        "authorize_mutation": False,
        "mode1_required": True,
        "production_registries_empty": True,
    }
    configs = adapter_configs if isinstance(adapter_configs, dict) else {}
    contexts = collector_contexts if isinstance(collector_contexts, dict) else {}
    capabilities = {
        adapter_id: discover_adapter_capability(adapter_id, configs.get(adapter_id))
        for adapter_id in WORKER_ADAPTER_ORDER
    }
    diagnostics = {}
    for adapter_id in WORKER_ADAPTER_ORDER:
        ctx = contexts.get(adapter_id)
        if ctx is None:
            cfg = configs.get(adapter_id)
            ctx = cfg if isinstance(cfg, dict) and (
                {"transport", "database", "enrollment", "probe", "session", "observation", "probes"}
                & set(cfg)
            ) else cfg
        diagnostics[adapter_id] = run_adapter_diagnostics(adapter_id, ctx)

    wan_admission = None
    if wan_paths is not None and wan_target:
        extra = wan_admission_kwargs if isinstance(wan_admission_kwargs, dict) else {}
        wan_admission = admit_wan_mutation(
            paths=wan_paths,
            target_path=wan_target,
            contract=wan_contract,
            now=stamp,
            **extra,
        )

    tech_admission = None
    tech = technitium if isinstance(technitium, dict) else None
    if tech is not None:
        tech_admission = admit_technitium_mutation(**{**tech, "now": tech.get("now", stamp)})

    next_case = schedule.get("next")
    next_adapter = None
    if isinstance(next_case, dict):
        next_adapter = next_case.get("adapter") or next_case.get("kind")

    execution_result = None
    # PR31-AUD-006: execution requires matching admission_token when WAN/DNS admitted.
    required_admission = execution.get("require_admission_token") if isinstance(execution, dict) else None
    if isinstance(execution, dict) and execution.get("drive") is True:
        token = None
        if wan_admission and wan_admission.get("allowed") is True:
            token = wan_admission.get("admission_token")
        if tech_admission and tech_admission.get("allowed") is True and token is None:
            token = (tech_admission.get("lock") or {}).get("dispatch")
        # A caller-computed token is not execution authority. Until the existing
        # transport engine can consume a durable, resource-bound redundancy
        # claim, do not hand guarded operations to the generic software engine.
        guarded_adapters = {"wan", "starlink", "teltonika", "technitium"}
        requested_adapter = execution.get("adapter_id")
        block_reason = None
        if required_admission is not None and required_admission != token:
            block_reason = "admission_execution_token_mismatch"
        elif not isinstance(next_case, dict):
            block_reason = "no_runnable_incident"
        elif wan_admission is not None and wan_admission.get("allowed") is not True:
            block_reason = "wan_admission_denied"
        elif (
            tech_admission is not None
            and tech_admission.get("allowed") is not True
            and execution.get("technitium_autonomous") is not True
        ):
            block_reason = "technitium_admission_denied"
        elif (
            (next_adapter in guarded_adapters or requested_adapter in guarded_adapters
             or wan_admission is not None or tech_admission is not None)
            and execution.get("technitium_autonomous") is not True
        ):
            block_reason = "guarded_transport_binding_required"
        elif execution.get("technitium_autonomous") is True and requested_adapter != "technitium":
            block_reason = "technitium_autonomous_adapter_required"
        elif next_adapter != requested_adapter:
            block_reason = "execution_adapter_mismatch"
        elif (next_case.get("incident", next_case.get("id")) != execution.get("incident")
              or next_case.get("generation") != execution.get("generation")
              or type(execution.get("generation")) is not int
              or next_case.get("device") != execution.get("device_id")
              or not next_case.get("resource_id")
              or next_case.get("phase") not in ("ready", "dispatching")):
            block_reason = "execution_case_mismatch"
        else:
            try:
                payload = execution["transport"].contract_payload()
                if (execution["transport"].resource_id() != next_case["resource_id"]
                        or not isinstance(payload, dict)
                        or not next_case.get("operation")
                        or payload.get("operation") != next_case["operation"]):
                    block_reason = "execution_resource_mismatch"
            except Exception:
                block_reason = "execution_contract_unavailable"
        if block_reason:
            execution_result = {
                "status": "blocked",
                "reason": block_reason,
                "authorize_mutation": False,
                "binds_execution": False,
                "planner_authorize_mutation": False,
            }
        elif execution.get("technitium_autonomous") is True:
            from resolver.technitium_recovery import DISPATCH_HEX, execute_technitium_autonomous_recovery

            tech_kwargs = execution.get("technitium") if isinstance(execution.get("technitium"), dict) else (tech or {})
            raw_dispatch = execution.get("dispatch")
            if not isinstance(raw_dispatch, str) or not DISPATCH_HEX.fullmatch(raw_dispatch):
                alt = tech_kwargs.get("dispatch")
                raw_dispatch = alt if isinstance(alt, str) and DISPATCH_HEX.fullmatch(alt) else raw_dispatch
            if not isinstance(raw_dispatch, str) or not DISPATCH_HEX.fullmatch(raw_dispatch):
                execution_result = {
                    "status": "blocked",
                    "reason": "dispatch_pad_forbidden",
                    "authorize_mutation": False,
                    "binds_execution": False,
                    "planner_authorize_mutation": False,
                    "phase": 33,
                }
            else:
                execution_result = execute_technitium_autonomous_recovery(
                    lock_database=tech_kwargs.get("database") or execution.get("fence_database"),
                    enrollment_database=execution["enrollment_database"],
                    requested_peer=tech_kwargs.get("requested_peer") or "dns1",
                    action=tech_kwargs.get("action") or "start",
                    dispatch=raw_dispatch,
                    fence_token=execution["fence_token"],
                    device_id=execution["device_id"],
                    resource_id=tech_kwargs.get("resource_id") or (next_case or {}).get("resource_id") or "systemd:technitium.service",
                    release_commit_sha=execution["release_commit_sha"],
                    independent_peer_probe=tech_kwargs.get("independent_peer_probe"),
                    emergency_stop_probe=(
                        tech_kwargs.get("emergency_stop_probe")
                        or execution.get("test_stop_probe")
                        or _fail_closed_emergency_stop_probe
                    ),
                    transport=execution["transport"],
                    fence_database=execution["fence_database"],
                    ledger_database=execution["ledger_database"],
                    incident=execution["incident"],
                    generation=execution["generation"],
                    expected_owner=execution["expected_owner"],
                    independent_verifier=execution.get("independent_verifier"),
                    expected_record=tech_kwargs.get("expected_record"),
                    topology_generation=tech_kwargs.get("topology_generation"),
                    peer_action_other=tech_kwargs.get("peer_action_other"),
                    test_stop_probe=execution.get("test_stop_probe"),
                    rollback_on_failure=False,
                    now=stamp,
                    reservation_database=tech_kwargs.get("reservation_database") or execution.get("reservation_database"),
                )
        else:
            execution_result = continuous_worker_drive_accepted_recovery(
                plan={**schedule, "authorize_mutation": False, "admission_token": token},
                adapter_id=execution["adapter_id"],
                transport=execution["transport"],
                dispatch=execution["dispatch"],
                fence_token=execution["fence_token"],
                fence_database=execution["fence_database"],
                ledger_database=execution["ledger_database"],
                incident=execution["incident"],
                generation=execution["generation"],
                expected_owner=execution["expected_owner"],
                enrollment_database=execution["enrollment_database"],
                device_id=execution["device_id"],
                release_commit_sha=execution["release_commit_sha"],
                independent_verifier=execution["independent_verifier"],
                test_stop_probe=execution.get("test_stop_probe"),
                rollback_on_failure=execution.get("rollback_on_failure", True),
            )

    # PR31/PR32: Mode 1 continuous-worker phase distinctions + renamed operating modes.
    from resolver.operating_modes import resolve_operating_mode

    mode1 = {
        "planning": True,
        "admitted": bool(
            (wan_admission and wan_admission.get("allowed") is True)
            or (tech_admission and tech_admission.get("allowed") is True)
            or (
                execution_result
                and execution_result.get("admission")
                and execution_result["admission"].get("allowed") is True
            )
        ),
        "executing": bool(
            execution_result
            and execution_result.get("status") not in (None, "blocked")
            and execution_result.get("reason") != "admission_execution_token_mismatch"
        ),
        # BUG-002: ok ≠ verified
        "verified": bool(
            execution_result
            and (
                execution_result.get("verified") is True
                or execution_result.get("status") in ("verified", "verified_automatic_repair")
            )
        ),
        "authorize_mutation": False,
    }
    operating = resolve_operating_mode(
        mode="mode1",
        rollback_on_failure=(execution or {}).get("rollback_on_failure", True) if isinstance(execution, dict) else True,
        mutations=True,
    )

    event_projection = None
    if event_bus is not None:
        from resolver.application.orchestration.event_bus_runtime import (
            diagnostics_to_discovery_observations,
            producer_project_with_bus,
        )

        event_projection = producer_project_with_bus(
            event_bus=event_bus,
            discovery_observations=diagnostics_to_discovery_observations(
                diagnostics, observed_at=stamp
            ),
            now=stamp,
        )

    return {
        "schedule": schedule,
        "capabilities": capabilities,
        "diagnostics": diagnostics,
        "wan_admission": wan_admission,
        "technitium_admission": tech_admission,
        "execution": execution_result,
        "mode1": mode1,
        "operating_mode": operating,
        "jira_memory": {
            "memory_assisted_plan_selection": True,
            "jira_lifecycle_isolated": True,
            "production_jira": False,
            "hermetic_only": True,
        },
        "next_adapter": next_adapter,
        "worker_adapter_order": list(WORKER_ADAPTER_ORDER),
        "service_secondary_order": list(SERVICE_SECONDARY_ORDER),
        "physical_capabilities": physical_recovery_capabilities(),
        "authorize_mutation": False,
        "mode1_required": True,
        "worker_integrated": bool(
            execution_result
            and (
                execution_result.get("handoff") == "execute_supported_software_adapter"
                or execution_result.get("phase") in (32, 33, 34, 35)
                or execution_result.get("start_only") is True
            )
        ),
        "engine_handoff_observed": bool(
            execution_result
            and (
                execution_result.get("handoff") == "execute_supported_software_adapter"
                or execution_result.get("phase") in (32, 33, 34, 35)
            )
        ),
        "production_registries_empty": (
            PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}
        ),
        "authority": "none",
        "automatic_write": False,
        "phase": 36,
        "observed": stamp,
        "physical_contracts": list(PHYSICAL_RECOVERY_CONTRACTS.keys()),
        "event_projection": event_projection,
        "bus": bool(event_bus is not None),
        "physical_writes": False,
        "execution_authorization": False,
    }


def worker_adapter_snapshot() -> dict:
    """Observational worker/adapter snapshot (no phase-named public API)."""
    base = adapter_priority_snapshot()
    from resolver.operating_modes import CANONICAL_OPERATING_MODES

    base["phase"] = 36
    base["worker_adapter_order"] = list(WORKER_ADAPTER_ORDER)
    base["worker_integrated"] = False  # True only when execution handoff exercised
    base["worker_integrated_requires_engine_handoff"] = True
    base["wan_guard"] = "wan_mutation_guard"
    base["technitium_guard"] = "technitium_redundancy_guard"
    base["technitium_autonomous"] = "technitium_recovery"
    base["collectors"] = "production_adapter_runtime"
    base["operating_modes"] = list(CANONICAL_OPERATING_MODES)
    base["physical_capabilities"] = list(physical_recovery_capabilities().keys())
    base["jira_memory"] = {
        "memory_assisted_plan_selection": True,
        "jira_lifecycle_isolated": True,
        "production_jira": False,
    }
    return base


# Temporary aliases for historical audit tests — prefer worker_adapter_snapshot.
phase29_adapter_snapshot = worker_adapter_snapshot
phase30_adapter_snapshot = worker_adapter_snapshot
phase31_adapter_snapshot = worker_adapter_snapshot
phase32_adapter_snapshot = worker_adapter_snapshot
phase33_adapter_snapshot = worker_adapter_snapshot
