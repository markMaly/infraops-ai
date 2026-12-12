"""Automatic remediation lifecycle — 15 authoritative steps (XXXVI.4).

Wires existing modules; does not introduce a parallel engine or bypass safety.
Every step names its owning implementation. Unknown bypass paths are out of scope
and remain fail-closed via executor_guard / enrollment / freeze checks.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class LifecycleStep:
    index: int
    id: str
    title: str
    owner_module: str
    owner_symbol: str
    safety_gate: str


REMEDIATION_LIFECYCLE_STEPS: tuple[LifecycleStep, ...] = (
    LifecycleStep(1, "incident_detection", "Incident detection", "resolver.continuous_inspection", "inspect", "executor_stop"),
    LifecycleStep(2, "event_normalization", "Event normalization", "resolver.incident_correlation", "normalize", "none"),
    LifecycleStep(3, "topology_discovery", "Infrastructure topology discovery", "resolver.adapter_priority", "topology_snapshot", "none"),
    LifecycleStep(4, "incident_correlation", "Incident correlation", "resolver.incident_correlation", "correlate", "none"),
    LifecycleStep(5, "historical_lookup", "Historical incident lookup", "resolver.incident_retrieval", "retrieve", "none"),
    LifecycleStep(6, "jira_knowledge", "Jira knowledge retrieval", "resolver.jira_sync", "search_or_create", "jira_hermetic"),
    LifecycleStep(7, "root_cause", "Root cause analysis", "resolver.root_cause", "analyze", "none"),
    LifecycleStep(8, "remediation_planning", "Remediation planning", "resolver.multi_step_repair", "plan", "enrollment"),
    LifecycleStep(9, "safety_policy", "Safety policy validation", "resolver.executor_guard", "unified_executor_stop_active", "emergency_stop"),
    LifecycleStep(10, "backup_rollback_prep", "Backup and rollback preparation", "resolver.software_recovery_ledger", "ensure_initialized", "ledger"),
    LifecycleStep(11, "remediation_execution", "Remediation execution", "resolver.execution_admission", "claim_execution", "admission_fence"),
    LifecycleStep(12, "independent_verify", "Independent recovery verification", "resolver.software_rollback_contracts", "validate_independent_evidence", "independent_probe"),
    LifecycleStep(13, "rollback_or_escalate", "Rollback or escalation", "resolver.software_rollback_contracts", "execute_software_rollback", "mode_policy"),
    LifecycleStep(14, "jira_sync", "Jira synchronization", "resolver.jira_sync", "sync_outbox", "jira_hermetic"),
    LifecycleStep(15, "incident_memory", "Incident memory persistence", "resolver.incident_retrieval", "persist_outcome", "durable_sqlite"),
)


class RemediationLifecycleRegistry:
    """Observational registry — resolves step owners without executing mutations."""

    def __init__(self, steps: tuple[LifecycleStep, ...] = REMEDIATION_LIFECYCLE_STEPS):
        self._steps = steps

    def steps(self) -> list[dict]:
        return [
            {
                "index": s.index,
                "id": s.id,
                "title": s.title,
                "owner_module": s.owner_module,
                "owner_symbol": s.owner_symbol,
                "safety_gate": s.safety_gate,
            }
            for s in self._steps
        ]

    def require_complete(self) -> bool:
        ids = [s.id for s in self._steps]
        return len(ids) == 15 and len(set(ids)) == 15 and ids == [s.id for s in sorted(self._steps, key=lambda x: x.index)]

    def resolve_owner(self, step_id: str) -> LifecycleStep | None:
        for step in self._steps:
            if step.id == step_id:
                return step
        return None

    def safety_gates(self) -> list[str]:
        return sorted({s.safety_gate for s in self._steps if s.safety_gate != "none"})


def lifecycle_snapshot() -> dict:
    reg = RemediationLifecycleRegistry()
    return {
        "ok": reg.require_complete(),
        "steps": reg.steps(),
        "safety_gates": reg.safety_gates(),
        "parallel_engine": False,
        "bypasses_safety": False,
        "phase": 36,
    }
