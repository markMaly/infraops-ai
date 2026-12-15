"""Trusted event-bus policy context — never derived from untrusted event payloads.

SEC-001: stop / auth / fencing / budget / maintenance / evidence / mode must come
from the runtime (bootstrap / operator config), not from InfrastructureEvent bodies.
Unknown safety → deny for mutating / simulation consumers. Physical writes held.

ARCH-006: request-scoped ``AuthIdentity`` — one resolve per request_id; no sticky
cross-request reuse of caller identity from a prior policy snapshot.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field, replace
from typing import Any, Literal, Mapping

ConsumerKind = Literal["observational", "simulation", "authorized_execution"]


@dataclass(frozen=True)
class AuthIdentity:
    """Request-scoped authenticated caller (ARCH-006)."""

    caller: str
    request_id: str
    issued_at: float
    policy_generation: int = 0

    @classmethod
    def issue(
        cls,
        caller: str,
        *,
        policy_generation: int = 0,
        request_id: str | None = None,
        issued_at: float | None = None,
    ) -> "AuthIdentity":
        return cls(
            caller=str(caller),
            request_id=str(request_id or uuid.uuid4().hex),
            issued_at=float(issued_at if issued_at is not None else time.time()),
            policy_generation=int(policy_generation),
        )


@dataclass(frozen=True)
class BusPolicyContext:
    """Runtime-injected safety context for bus policy gates."""

    operating_mode: str | None = None
    emergency_stop: bool | None = None
    unified_stop_active: bool | None = None
    freeze_intact: bool | None = None
    evidence_age_seconds: float | None = None
    max_evidence_age_seconds: float = 300.0
    budget_remaining: float | None = None
    in_maintenance_window: bool | None = None
    device_authorized: bool | None = None
    action_authorized: bool | None = None
    blast_radius_ok: bool | None = None
    enrollment_ok: bool | None = None
    fencing_ok: bool | None = None
    # Bus path never authorizes physical writes (held / NO-GO).
    physical_writes_authorized: bool = False
    path_kind: str = "primary"
    source: str = "runtime"
    detail: Mapping[str, Any] = field(default_factory=dict)
    # ARCH-006: request-scoped identity (preferred over sticky detail caller alone).
    auth_identity: AuthIdentity | None = None
    policy_generation: int = 0

    def with_updates(self, **kwargs: Any) -> "BusPolicyContext":
        # Policy mutations bump generation so stale request identities cannot reuse.
        if "policy_generation" not in kwargs:
            kwargs = {**kwargs, "policy_generation": int(self.policy_generation) + 1}
        return replace(self, **kwargs)

    def as_dict(self) -> dict[str, Any]:
        return {
            "operating_mode": self.operating_mode,
            "emergency_stop": self.emergency_stop,
            "unified_stop_active": self.unified_stop_active,
            "freeze_intact": self.freeze_intact,
            "evidence_age_seconds": self.evidence_age_seconds,
            "max_evidence_age_seconds": self.max_evidence_age_seconds,
            "budget_remaining": self.budget_remaining,
            "in_maintenance_window": self.in_maintenance_window,
            "device_authorized": self.device_authorized,
            "action_authorized": self.action_authorized,
            "blast_radius_ok": self.blast_radius_ok,
            "enrollment_ok": self.enrollment_ok,
            "fencing_ok": self.fencing_ok,
            "physical_writes_authorized": False,
            "path_kind": self.path_kind,
            "source": self.source,
            "detail": dict(self.detail),
            "auth_identity": (
                {
                    "caller": self.auth_identity.caller,
                    "request_id": self.auth_identity.request_id,
                    "issued_at": self.auth_identity.issued_at,
                    "policy_generation": self.auth_identity.policy_generation,
                }
                if self.auth_identity is not None
                else None
            ),
            "policy_generation": self.policy_generation,
        }

    def unknown_safety_fields(self) -> list[str]:
        """Fields that must be known for mutating / simulation gates."""
        required = {
            "operating_mode": self.operating_mode,
            "emergency_stop": self.emergency_stop,
            "unified_stop_active": self.unified_stop_active,
            "freeze_intact": self.freeze_intact,
            "evidence_age_seconds": self.evidence_age_seconds,
            "budget_remaining": self.budget_remaining,
            "in_maintenance_window": self.in_maintenance_window,
            "device_authorized": self.device_authorized,
            "action_authorized": self.action_authorized,
            "blast_radius_ok": self.blast_radius_ok,
            "enrollment_ok": self.enrollment_ok,
            "fencing_ok": self.fencing_ok,
        }
        return [name for name, value in required.items() if value is None]

    @classmethod
    def fail_closed_default(cls) -> "BusPolicyContext":
        """All safety unknown — mutating consumers must deny."""
        return cls(source="fail_closed_default")

    @classmethod
    def from_environ(cls, environ: Mapping[str, str] | None) -> "BusPolicyContext":
        """Build trusted context from process/runtime env only (never event payload)."""
        env = dict(environ or {})

        def _bool(key: str) -> bool | None:
            raw = (env.get(key) or "").strip().lower()
            if raw == "":
                return None
            if raw in {"1", "true", "yes", "on"}:
                return True
            if raw in {"0", "false", "no", "off"}:
                return False
            return None

        def _float(key: str) -> float | None:
            raw = (env.get(key) or "").strip()
            if raw == "":
                return None
            try:
                return float(raw)
            except ValueError:
                return None

        mode = (env.get("INFRAOPS_OPERATING_MODE") or "").strip() or None
        return cls(
            operating_mode=mode,
            emergency_stop=_bool("INFRAOPS_EMERGENCY_STOP"),
            unified_stop_active=_bool("INFRAOPS_UNIFIED_STOP"),
            freeze_intact=_bool("INFRAOPS_FREEZE_INTACT"),
            evidence_age_seconds=_float("INFRAOPS_EVIDENCE_AGE_SECONDS"),
            max_evidence_age_seconds=float(env.get("INFRAOPS_MAX_EVIDENCE_AGE_SECONDS") or 300.0),
            budget_remaining=_float("INFRAOPS_BUDGET_REMAINING"),
            in_maintenance_window=_bool("INFRAOPS_IN_MAINTENANCE_WINDOW"),
            device_authorized=_bool("INFRAOPS_DEVICE_AUTHORIZED"),
            action_authorized=_bool("INFRAOPS_ACTION_AUTHORIZED"),
            blast_radius_ok=_bool("INFRAOPS_BLAST_RADIUS_OK"),
            enrollment_ok=_bool("INFRAOPS_ENROLLMENT_OK"),
            fencing_ok=_bool("INFRAOPS_FENCING_OK"),
            physical_writes_authorized=False,
            path_kind="primary",
            source="environ",
        )


def resolve_consumer_kind(
    *,
    mutates: bool,
    kind: str | None = None,
) -> ConsumerKind:
    """Map registration flags to a consumer kind. Unknown → observational fail-safe."""
    raw = str(kind or "").strip().lower()
    if raw in {"observational", "observe", "projection"}:
        return "observational"
    if raw in {"simulation", "simulate", "simulated"}:
        return "simulation"
    if raw in {"authorized_execution", "execution", "authorized"}:
        return "authorized_execution"
    if mutates:
        # Mutating without explicit kind → simulation (still fail-closed on unknown safety).
        return "simulation"
    return "observational"
