"""Automatic remediation lifecycle — 15 authoritative steps.

Binds to real owner callables. Does not introduce a parallel recovery engine.
"""
from __future__ import annotations

import importlib
import inspect
from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class LifecycleStep:
    index: int
    id: str
    title: str
    owner_module: str
    owner_symbol: str
    safety_gate: str


# Owner symbols verified against live modules (BUG-XXXVII-004).
# Step 2 = heuristic episode index (legacy engine helper).
# Step 4 = open-incident API clustering via request-local façade (R3).
REMEDIATION_LIFECYCLE_STEPS: tuple[LifecycleStep, ...] = (
    LifecycleStep(1, "incident_detection", "Incident detection", "resolver.continuous_inspection", "continuous_inspection_collect", "executor_stop"),
    LifecycleStep(2, "event_normalization", "Event normalization", "resolver.incident_correlation", "active_incident_hypotheses", "none"),
    LifecycleStep(3, "topology_discovery", "Infrastructure topology discovery", "resolver.adapter_priority", "discover_topology_edge", "none"),
    LifecycleStep(
        4,
        "incident_correlation",
        "Incident correlation",
        "resolver.application.use_cases.incident_correlation_facade",
        "correlate_open_incidents",
        "none",
    ),
    LifecycleStep(5, "historical_lookup", "Historical incident lookup", "resolver.incident_retrieval", "retrieve_related_incidents", "none"),
    LifecycleStep(6, "jira_knowledge", "Jira knowledge retrieval", "resolver.jira_sync", "jira_probe", "jira_hermetic"),
    LifecycleStep(7, "root_cause", "Root cause analysis", "resolver.root_cause", "root_cause_candidates", "none"),
    LifecycleStep(8, "remediation_planning", "Remediation planning", "resolver.multi_step_repair", "multi_step_repair", "enrollment"),
    LifecycleStep(9, "safety_policy", "Safety policy validation", "resolver.executor_guard", "unified_executor_stop_active", "emergency_stop"),
    LifecycleStep(10, "backup_rollback_prep", "Backup and rollback preparation", "resolver.software_recovery_ledger", "ensure_initialized", "ledger"),
    LifecycleStep(11, "remediation_execution", "Remediation execution", "resolver.execution_admission", "claim_execution", "admission_fence"),
    LifecycleStep(12, "independent_verify", "Independent recovery verification", "resolver.software_rollback_contracts", "validate_independent_evidence", "independent_probe"),
    LifecycleStep(13, "rollback_or_escalate", "Rollback or escalation", "resolver.software_rollback_contracts", "execute_software_contract", "mode_policy"),
    LifecycleStep(14, "jira_sync", "Jira synchronization", "resolver.jira_sync", "jira_probe", "jira_hermetic"),
    LifecycleStep(15, "incident_memory", "Incident memory persistence", "resolver.incident_retrieval", "record_retrieval_decision", "durable_sqlite"),
)

_MUTATION_STEPS = frozenset({"remediation_execution", "rollback_or_escalate"})
_PRE_MUTATION_GATES = frozenset({"emergency_stop", "enrollment", "admission_fence", "ledger"})


class RemediationLifecycleRegistry:
    """Registry that resolves and verifies step owners against runtime modules."""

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
        indexes = [s.index for s in self._steps]
        return (
            len(ids) == 15
            and len(set(ids)) == 15
            and indexes == list(range(1, 16))
            and ids == [s.id for s in sorted(self._steps, key=lambda x: x.index)]
            and not self.verify_owners()
        )

    def resolve_owner(self, step_id: str) -> LifecycleStep | None:
        for step in self._steps:
            if step.id == step_id:
                return step
        return None

    def safety_gates(self) -> list[str]:
        return sorted({s.safety_gate for s in self._steps if s.safety_gate != "none"})

    def resolve_callable(self, step: LifecycleStep) -> Callable[..., Any]:
        module = importlib.import_module(step.owner_module)
        if not hasattr(module, step.owner_symbol):
            raise AttributeError(f"missing_owner:{step.owner_module}.{step.owner_symbol}")
        fn = getattr(module, step.owner_symbol)
        if not callable(fn):
            raise TypeError(f"owner_not_callable:{step.owner_module}.{step.owner_symbol}")
        return fn

    def verify_owners(self) -> list[str]:
        errors: list[str] = []
        for step in self._steps:
            try:
                fn = self.resolve_callable(step)
                # Reject obviously wrong bindings (must be function/method, not module).
                if inspect.ismodule(fn):
                    errors.append(f"{step.id}:owner_is_module")
            except Exception as exc:  # noqa: BLE001 — collect all binding failures
                errors.append(f"{step.id}:{exc}")
        return errors

    def mutation_steps_have_prior_safety_gates(self) -> bool:
        by_index = {s.index: s for s in self._steps}
        for step in self._steps:
            if step.id not in _MUTATION_STEPS:
                continue
            prior_gates = {
                by_index[i].safety_gate
                for i in range(1, step.index)
                if by_index[i].safety_gate != "none"
            }
            if not prior_gates.intersection(_PRE_MUTATION_GATES):
                return False
        return True

    def independent_verify_before_closure(self) -> bool:
        ids = [s.id for s in sorted(self._steps, key=lambda x: x.index)]
        try:
            return ids.index("independent_verify") < ids.index("incident_memory")
        except ValueError:
            return False


def _parallel_engine_evidence() -> tuple[bool, tuple[str, ...]]:
    from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
    from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

    evidence = []
    parallel = False
    if PRODUCTION_ROLLBACK_ADAPTERS or PRODUCTION_MULTI_STEP_PLANS:
        parallel = True
        evidence.append("production_registries_nonempty")
    else:
        evidence.append("production_registries_empty")
    return parallel, tuple(evidence)


def _bypasses_safety_evidence(reg: RemediationLifecycleRegistry) -> tuple[bool, tuple[str, ...]]:
    evidence = []
    bypass = False
    owner_errors = reg.verify_owners()
    if owner_errors:
        bypass = True
        evidence.append("unresolved_owners")
    if not reg.mutation_steps_have_prior_safety_gates():
        bypass = True
        evidence.append("mutation_without_prior_safety_gate")
    if not reg.independent_verify_before_closure():
        bypass = True
        evidence.append("closure_before_independent_verify")
    if not bypass:
        evidence.append("safety_gates_ordered")
        evidence.append("owners_resolved")
    return bypass, tuple(evidence)


def lifecycle_snapshot() -> dict:
    from resolver.application.use_cases.incident_correlation_facade import (
        CORRELATION_API_ENTRYPOINT,
    )

    reg = RemediationLifecycleRegistry()
    parallel, parallel_evidence = _parallel_engine_evidence()
    bypass, bypass_evidence = _bypasses_safety_evidence(reg)
    return {
        "ok": reg.require_complete() and not parallel and not bypass,
        "steps": reg.steps(),
        "safety_gates": reg.safety_gates(),
        "parallel_engine": parallel,
        "parallel_engine_evidence": list(parallel_evidence),
        "bypasses_safety": bypass,
        "bypasses_safety_evidence": list(bypass_evidence),
        "owner_errors": reg.verify_owners(),
        "correlation_api_entrypoint": CORRELATION_API_ENTRYPOINT,
        "phase": 37,
    }
