"""JARVIS 3.0 Phase 6 — self-healing domain contracts (simulation-first).

Pure domain types. No SQLite/HTTP/device SDK imports.
Physical execution is never authorized from these types.
Twin scenario and Phase 4 memory remain DEPENDENCY_BLOCKED at the port boundary.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping

SCHEMA_VERSION = "jarvis-self-heal-v1"

# INT-003 sandbox lifecycle stages (ordered).
SANDBOX_LIFECYCLE_STAGES: tuple[str, ...] = (
    "detection",
    "rca",
    "dependency_analysis",
    "recovery_plan",
    "simulation",
    "policy_admission",
    "sandbox_execution",
    "independent_verification",
    "rollback",
    "verified_outcome_memory",
)

HealSignalKind = Literal[
    "service_unhealthy",
    "dns_path_loss",
    "power_path_loss",
    "control_plane_degraded",
    "adapter_unavailable",
    "network_path_loss",
    "unknown",
]

HealDisposition = Literal[
    "detect",
    "diagnose",
    "plan",
    "simulate",
    "escalate",
    "halt",
    "blocked",
]

EvidenceClass = Literal[
    "synthetic",
    "hermetic",
    "observed",
    "enrolled",
    "unavailable",
    "policy",
    "unknown",
]

Authority = Literal["none", "admission"]

SliceStatus = Literal[
    "READY",
    "IN_PROGRESS",
    "DEPENDENCY_BLOCKED",
    "IMPLEMENTED",
    "VERIFIED",
    "ACCEPTED",
]


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _require_nonempty(name: str, value: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{name}_required")
    if len(text) > 256:
        raise ValueError(f"{name}_too_long")
    return text


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:
        raise ValueError("timestamp_invalid")
    return stamp


@dataclass(frozen=True)
class HealObservation:
    """Raw observational input for heal detection — never invents metrics."""

    id: str
    subject: str
    source: str
    status: str
    observed_at: float = field(default_factory=time.time)
    evidence_class: EvidenceClass = "observed"
    adapter_id: str | None = None
    symptoms: tuple[str, ...] = ()
    attributes: Mapping[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "subject", _require_nonempty("subject", self.subject))
        object.__setattr__(self, "source", _require_nonempty("source", self.source))
        object.__setattr__(self, "status", _require_nonempty("status", self.status))
        if self.evidence_class not in (
            "synthetic",
            "hermetic",
            "observed",
            "enrolled",
            "unavailable",
            "policy",
            "unknown",
        ):
            raise ValueError("evidence_class_invalid")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.attributes.get("invented_data") is True:
            raise ValueError("invented_data_forbidden")


@dataclass(frozen=True)
class HealSignal:
    """Detected heal candidate — advisory only; no execution authority."""

    id: str
    kind: HealSignalKind
    subject: str
    severity: str
    disposition: HealDisposition = "detect"
    observed_at: float = field(default_factory=time.time)
    observation_id: str | None = None
    adapter_id: str | None = None
    evidence_class: EvidenceClass = "observed"
    authority: Authority = "none"
    physical_writes: bool = False
    reason: str = ""
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "subject", _require_nonempty("subject", self.subject))
        object.__setattr__(self, "severity", _require_nonempty("severity", self.severity))
        if self.kind not in (
            "service_unhealthy",
            "dns_path_loss",
            "power_path_loss",
            "control_plane_degraded",
            "adapter_unavailable",
            "network_path_loss",
            "unknown",
        ):
            raise ValueError("heal_signal_kind_invalid")
        if self.disposition not in (
            "detect",
            "diagnose",
            "plan",
            "simulate",
            "escalate",
            "halt",
            "blocked",
        ):
            raise ValueError("disposition_invalid")
        if self.authority not in ("none", "admission"):
            raise ValueError("authority_invalid")
        if self.physical_writes:
            raise ValueError("heal_signal_physical_writes_forbidden")
        if self.authority == "admission":
            raise ValueError("heal_signal_admission_authority_forbidden")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))


@dataclass(frozen=True)
class HealDiagnosis:
    """Diagnose step output — hypothesis only, never a mutation permit."""

    id: str
    signal_id: str
    hypothesis: str
    confidence: float
    disposition: HealDisposition = "diagnose"
    observed_at: float = field(default_factory=time.time)
    evidence_ids: tuple[str, ...] = ()
    authority: Authority = "none"
    physical_writes: bool = False
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "signal_id", _require_nonempty("signal_id", self.signal_id))
        object.__setattr__(self, "hypothesis", _require_nonempty("hypothesis", self.hypothesis))
        if not (0.0 <= float(self.confidence) <= 1.0):
            raise ValueError("confidence_out_of_range")
        if self.physical_writes:
            raise ValueError("diagnosis_physical_writes_forbidden")
        if self.authority != "none":
            raise ValueError("diagnosis_authority_must_be_none")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))


@dataclass(frozen=True)
class CascadePrecheckEvidence:
    """Typed cascade precheck result. Incomplete → planner must block."""

    completed: bool
    allowed: bool
    reason: str
    target: str
    physical_writes: bool = False
    admission_auto_granted: bool = False
    blocks: tuple[str, ...] = ()
    detail: Mapping[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "target", _require_nonempty("target", self.target))
        object.__setattr__(self, "reason", _require_nonempty("reason", self.reason))
        if self.physical_writes:
            raise ValueError("cascade_physical_writes_forbidden")
        if self.admission_auto_granted:
            raise ValueError("cascade_admission_auto_grant_forbidden")
        if self.allowed and not self.completed:
            raise ValueError("cascade_allowed_requires_completed")


@dataclass(frozen=True)
class DryRunHealPlan:
    """Simulation-only remediation plan. Never authorizes physical writes."""

    id: str
    signal_id: str
    diagnosis_id: str
    objective: str
    target: str
    action_kinds: tuple[str, ...]
    cascade_precheck: CascadePrecheckEvidence
    disposition: HealDisposition = "simulate"
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    physical_writes: bool = False
    execution_authorization: bool = False
    twin_status: SliceStatus = "DEPENDENCY_BLOCKED"
    memory_status: SliceStatus = "DEPENDENCY_BLOCKED"
    policy_halt_reason: str | None = None
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "signal_id", _require_nonempty("signal_id", self.signal_id))
        object.__setattr__(self, "diagnosis_id", _require_nonempty("diagnosis_id", self.diagnosis_id))
        object.__setattr__(self, "objective", _require_nonempty("objective", self.objective))
        object.__setattr__(self, "target", _require_nonempty("target", self.target))
        if self.physical_writes or self.execution_authorization:
            raise ValueError("dry_run_plan_must_not_authorize_execution")
        if self.authority != "none":
            raise ValueError("dry_run_plan_authority_must_be_none")
        if not self.cascade_precheck.completed:
            raise ValueError("dry_run_plan_requires_completed_cascade")
        if not self.cascade_precheck.allowed and self.disposition == "simulate":
            raise ValueError("dry_run_simulate_requires_cascade_allow")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))


@dataclass(frozen=True)
class SimulatedHealAttempt:
    """Record of a simulated (non-physical) heal attempt."""

    id: str
    plan_id: str
    status: str
    verified: bool
    observed_at: float = field(default_factory=time.time)
    physical_writes: bool = False
    execution_authorization: bool = False
    authority: Authority = "none"
    reason: str = "simulated_only"
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "plan_id", _require_nonempty("plan_id", self.plan_id))
        object.__setattr__(self, "status", _require_nonempty("status", self.status))
        if self.physical_writes or self.execution_authorization:
            raise ValueError("simulated_attempt_physical_forbidden")
        if self.authority != "none":
            raise ValueError("simulated_attempt_authority_must_be_none")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))


@dataclass(frozen=True)
class HealVerifyResult:
    """Independent verification result — HTTP 200 alone cannot set verified=True."""

    id: str
    plan_id: str
    verified: bool
    reason: str
    observed_at: float = field(default_factory=time.time)
    http_status_ok: bool | None = None
    independent_evidence: bool = False
    physical_writes: bool = False
    authority: Authority = "none"
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        object.__setattr__(self, "plan_id", _require_nonempty("plan_id", self.plan_id))
        object.__setattr__(self, "reason", _require_nonempty("reason", self.reason))
        if self.physical_writes:
            raise ValueError("verify_physical_writes_forbidden")
        if self.authority != "none":
            raise ValueError("verify_authority_must_be_none")
        # Transport alone must never yield verified=true.
        if self.verified and self.http_status_ok is True and not self.independent_evidence:
            raise ValueError("http_200_is_not_verification")
        if self.verified and not self.independent_evidence:
            raise ValueError("verified_requires_independent_evidence")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))


@dataclass(frozen=True)
class HealBudgetState:
    """Control-plane heal budget / cooldown — fail closed when exhausted."""

    subject: str
    budget_remaining: int
    cooldown_ok: bool
    window_seconds: int = 3600
    observed_at: float = field(default_factory=time.time)
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "subject", _require_nonempty("subject", self.subject))
        if self.budget_remaining < 0:
            raise ValueError("budget_remaining_negative")
        if self.window_seconds < 1:
            raise ValueError("window_seconds_invalid")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))

    @property
    def exhausted(self) -> bool:
        return self.budget_remaining <= 0 or not self.cooldown_ok


@dataclass(frozen=True)
class TwinScenarioStatus:
    """Honest twin dependency status — never fabricates cascade sim results."""

    status: SliceStatus
    reason: str
    physical_writes: bool = False
    admission_auto_granted: bool = False
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.status not in (
            "READY",
            "IN_PROGRESS",
            "DEPENDENCY_BLOCKED",
            "IMPLEMENTED",
            "VERIFIED",
            "ACCEPTED",
        ):
            raise ValueError("twin_status_invalid")
        object.__setattr__(self, "reason", _require_nonempty("reason", self.reason))
        if self.physical_writes or self.admission_auto_granted:
            raise ValueError("twin_status_must_not_authorize")


@dataclass(frozen=True)
class AdapterDryRunResult:
    """Per-device adapter dry-run / blocked-execute outcome (Phase 6).

    Physical execute remains DEPENDENCY_BLOCKED until operator GO + admission.
    Production maps must stay empty; unsupported adapters escalate.
    """

    adapter_id: str
    mode: Literal["dry_run", "execute"]
    status: SliceStatus
    reason: str
    action_kinds: tuple[str, ...] = ()
    physical_writes: bool = False
    execution_authorization: bool = False
    admission_auto_granted: bool = False
    authority: Authority = "none"
    production_maps_empty: bool = True
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "adapter_id", _require_nonempty("adapter_id", self.adapter_id))
        object.__setattr__(self, "reason", _require_nonempty("reason", self.reason))
        if self.mode not in ("dry_run", "execute"):
            raise ValueError("adapter_mode_invalid")
        if self.status not in (
            "READY",
            "IN_PROGRESS",
            "DEPENDENCY_BLOCKED",
            "IMPLEMENTED",
            "VERIFIED",
            "ACCEPTED",
        ):
            raise ValueError("adapter_status_invalid")
        if self.physical_writes or self.execution_authorization or self.admission_auto_granted:
            raise ValueError("adapter_result_must_not_authorize")
        if self.authority != "none":
            raise ValueError("adapter_authority_must_be_none")
        if not self.production_maps_empty:
            raise ValueError("production_maps_must_remain_empty")
        if self.mode == "execute" and self.status != "DEPENDENCY_BLOCKED":
            raise ValueError("adapter_execute_must_be_dependency_blocked")


def new_heal_observation(**kwargs: Any) -> HealObservation:
    kwargs.setdefault("id", _new_id("hob"))
    return HealObservation(**kwargs)


def new_heal_signal(**kwargs: Any) -> HealSignal:
    kwargs.setdefault("id", _new_id("hsig"))
    kwargs.setdefault("physical_writes", False)
    kwargs.setdefault("authority", "none")
    return HealSignal(**kwargs)


def new_heal_diagnosis(**kwargs: Any) -> HealDiagnosis:
    kwargs.setdefault("id", _new_id("hdiag"))
    return HealDiagnosis(**kwargs)


def new_dry_run_plan(**kwargs: Any) -> DryRunHealPlan:
    kwargs.setdefault("id", _new_id("hplan"))
    kwargs.setdefault("physical_writes", False)
    kwargs.setdefault("execution_authorization", False)
    kwargs.setdefault("authority", "none")
    return DryRunHealPlan(**kwargs)
