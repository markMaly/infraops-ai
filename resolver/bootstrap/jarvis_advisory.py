"""Opt-in package composition. No device discovery, provider calls or recovery execution."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from resolver.application.adapters.self_healing import (
    AttestedHealVerificationPort, CascadeProtectionHealAdapter, HealDeviceAdapterRouter,
)
from resolver.application.orchestration.twin_composition import compose_digital_twin_platform
from resolver.application.use_cases.disaster_recovery import DisasterRecoveryService
from resolver.application.use_cases.security_center import SecurityCenterService
from resolver.application.use_cases.self_healing_planner import SelfHealDryRunPlanner
from resolver.application.use_cases.self_healing_policy import SelfHealPolicyGate
from resolver.infrastructure.persistence.memory_store import SqliteMemoryStore
from resolver.infrastructure.security.audit_trail import SqliteSecurityAuditTrail
from resolver.infrastructure.security.grounding import HybridGroundingAdapter
from resolver.infrastructure.twin.event_projection import EventStoreTwinSource


@dataclass(frozen=True)
class AdvisoryServices:
    twin: Any
    graph: Any
    memory: SqliteMemoryStore
    recovery: DisasterRecoveryService
    security: SecurityCenterService
    audit: SqliteSecurityAuditTrail
    planner: SelfHealDryRunPlanner

    def summary(self):
        chain = self.audit.verify_chain()
        return {
            "ok": chain.get("ok") is True,
            "mode": "advisory",
            "topology_source": "catalog_and_enrollment",
            "live_observations_verified": False,
            "predictive_surfaces": self.twin.predictive.readiness(),
            "audit_chain_ok": chain.get("ok") is True,
            "external_anchor_verified": False,
            "recovery_outbox": dict(self.recovery.outbox_status_counts()),
            "self_healing": "dry_run_only",
            "physical_writes": False, "authority": "none", "production_go": False,
        }


def build_advisory(env: Mapping[str, str], stack: Mapping[str, Any]) -> AdvisoryServices:
    if (env.get("INFRAOPS_ALLOW_PHYSICAL_WRITES", "0").lower() not in ("0", "false")
            or env.get("INFRAOPS_OPERATING_MODE", "shadow").lower() != "shadow"):
        raise ValueError("jarvis_requires_shadow_mode")
    if not stack.get("wired") or not stack.get("lifecycle", {}).get("ok"):
        raise ValueError("jarvis_requires_durable_eda")
    db = Path(stack["database"])
    memory_path = Path(env.get("INFRAOPS_TWIN_MEMORY_DB", ""))
    if (not db.is_absolute() or not memory_path.is_absolute()
            or db.resolve() == memory_path.resolve()
            or (memory_path.exists() and os.path.samefile(db, memory_path))):
        raise ValueError("jarvis_requires_separate_absolute_memory_db")
    deps = json.loads(env.get("INFRAOPS_DEPENDENCIES") or "{}")
    if not isinstance(deps, dict) or not all(
        isinstance(parents, list) and all(isinstance(p, str) and p for p in parents)
        for parents in deps.values()
    ):
        raise ValueError("invalid_jarvis_dependencies")
    memory = SqliteMemoryStore(memory_path)
    memory.ensure_schema()
    twin = compose_digital_twin_platform(
        memory_store=memory, events=EventStoreTwinSource(stack["event_store"]),
        enrolled_dependencies=deps,
    )
    for child, parents in deps.items():
        for key in (child, *parents):
            if not (twin.registry.get_by_name(key) or twin.registry.get_by_adapter(key)
                    or twin.registry.get(key)):
                raise ValueError("unknown_jarvis_dependency")
    graph = twin.graph()
    graph.assert_acyclic()
    audit = SqliteSecurityAuditTrail(db)
    security = SecurityCenterService(
        audit=audit, grounding=HybridGroundingAdapter(
            memory_store=memory, twin_graph=graph, twin_registry=twin.registry,
        ),
    )
    router = HealDeviceAdapterRouter()
    if not router.production_maps_empty():
        raise RuntimeError("jarvis_requires_empty_execution_registry")
    return AdvisoryServices(
        twin=twin, graph=graph, memory=memory, security=security, audit=audit,
        planner=SelfHealDryRunPlanner(
            cascade=CascadeProtectionHealAdapter(), policy=SelfHealPolicyGate(),
            verification=AttestedHealVerificationPort(), adapters=router,
        ),
        recovery=DisasterRecoveryService(stack["disaster_recovery_store"], event_bus=stack["event_bus"]),
    )
