"""EDA-010/016/017 — fenced execution context (domain-visible).

Handlers receive an ``ExecutionContext`` (aliased as ``DeliveryContext``) on
``event["__delivery__"]`` / ``event["__execution__"]``. Cancellation is
cooperative *and* transactional: business effects must go through
``run_protected`` so a lost lease cannot commit stale work.

Identity fields are set at construction and not reassigned. Cancel state lives
on a shared ``CancelToken`` so the context remains safely shareable across the
renew thread and handler without mutating frozen identity.

Consumer-claim fencing tokens are independently monotonic (no outbox ABA reuse).
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, TypeVar

from resolver.domain.contracts.protected_uow import ProtectedWritePort

T = TypeVar("T")
UowEffect = Callable[[ProtectedWritePort], T]


class LeaseCancelledError(RuntimeError):
    """Raised when a delivery fence is cancelled or the durable claim is lost."""


@dataclass
class CancelToken:
    """Mutable cancel signal shared by renew loop and handler."""

    _event: threading.Event = field(default_factory=threading.Event)
    reason: str = "lease_renewal_failed"

    def is_set(self) -> bool:
        return self._event.is_set()

    def set(self, reason: str = "lease_renewal_failed") -> None:
        self.reason = str(reason or "lease_renewal_failed")
        self._event.set()


@dataclass
class DeadlineBox:
    """Mutable wall deadline — extended on successful lease renew."""

    at: float = 0.0

    def extend(self, until: float) -> None:
        self.at = max(float(self.at or 0.0), float(until))


@dataclass(frozen=True)
class ExecutionContext:
    """Fenced execution context for one (consumer_id, event_id) delivery attempt.

    Typed identity (immutable) + cancel/deadline tokens (shared mutable). Brief fields:
    event_id, consumer_id, worker_id, consumer_fence, outbox_fence, lease ownership,
    cancel signal, idempotency_key, correlation_id, causation_id, trusted policy
    context, deadline.
    """

    event_id: str
    consumer_id: str
    worker_id: str
    consumer_fence: int
    outbox_fence: int | None = None
    outbox_id: int | None = None
    lease_owner: str = ""
    idempotency_key: str = ""
    correlation_id: str | None = None
    causation_id: str | None = None
    policy_context: Mapping[str, Any] | None = None
    policy_generation: int = 0
    deadline_box: DeadlineBox = field(default_factory=DeadlineBox)
    cancel_token: CancelToken = field(default_factory=CancelToken)
    # Injected by the bus — verifies durable claim ownership + live lease.
    _claim_alive: Callable[[], bool] | None = field(default=None, repr=False)
    # Injected by the bus — verifies current execution policy and stop generation.
    _policy_alive: Callable[[], bool] | None = field(default=None, repr=False)
    # Injected by the bus — verifies durable outbox lease (dispatch path).
    _outbox_alive: Callable[[], bool] | None = field(default=None, repr=False)
    # Injected by the bus — fenced Unit of Work (EDA-010/021).
    _run_protected: Callable[[UowEffect], Any] | None = field(default=None, repr=False)
    group: str = "default"
    sequence: int = 0
    require_outbox_ownership: bool = False

    # --- compatibility aliases (Round 5 / WIP surface) ---
    @property
    def fencing_token(self) -> int:
        return int(self.consumer_fence)

    @property
    def outbox_fencing_token(self) -> int | None:
        return self.outbox_fence

    @property
    def cancel(self) -> threading.Event:
        return self.cancel_token._event

    @property
    def deadline(self) -> float:
        return float(self.deadline_box.at or 0.0)

    def extend_deadline(self, until: float) -> None:
        self.deadline_box.extend(until)

    def cancelled(self) -> bool:
        """True when the renew loop cancelled or the durable lease is gone.

        Handlers observe cooperative cancel through this probe. Relying only on
        the renew-thread token misses expiry when the outbox/consumer lease is
        already dead in SQLite (EDA-010/011).
        """
        if self.cancel_token.is_set():
            return True
        if self._policy_alive is not None and not self._policy_alive():
            self.signal_cancel("policy_changed_or_stop_active")
            return True
        # Probe durable expiry only. A completed UoW claim is not a cancel
        # (EDA-010 post-handler check). ``_claim_alive`` / ``_outbox_alive``
        # here mean "lease expired or fence lost while still delivering".
        if self._claim_alive is not None and not self._claim_alive():
            self.signal_cancel("claim_not_alive")
            return True
        if self._outbox_alive is not None and not self._outbox_alive():
            self.signal_cancel("outbox_lease_expired")
            return True
        return False

    def signal_cancel(self, reason: str = "lease_renewal_failed") -> None:
        self.cancel_token.set(reason)

    def cancel_reason(self) -> str:
        if self.cancel_token.is_set():
            return str(self.cancel_token.reason or "lease_renewal_failed_cancelled")
        return "lease_renewal_failed_cancelled"

    def ensure_active(self) -> None:
        """Fail closed if cancelled or durable claim is no longer live.

        Deadline is extended by renewals; claim_alive is the durable source of
        truth for lease ownership. A stale static deadline must not cancel a
        handler whose claim lease was renewed.
        """
        if self.cancelled():
            raise LeaseCancelledError(self.cancel_reason())
        # Soft deadline: only after claim probe — if claim is alive but wall
        # deadline drifted, extend rather than false-cancel mid-renew.
        if self.deadline and time.time() > float(self.deadline):
            # Renew thread may be mid-flight; claim_alive already passed.
            self.extend_deadline(time.time() + 0.05)

    def run_protected(self, effect: UowEffect) -> Any:
        """Fenced Unit of Work: ownership + business + receipt in one txn.

        Post-commit cancel does not roll back committed work — validate inside
        the UoW before COMMIT so stale workers never land protected effects.
        """
        if self.cancel_token.is_set():
            raise LeaseCancelledError(self.cancel_reason())
        if self._run_protected is None:
            raise RuntimeError("fenced_uow_required")
        return self._run_protected(effect)

    def as_trace(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "consumer_id": self.consumer_id,
            "worker_id": self.worker_id,
            "consumer_fence": self.consumer_fence,
            "fencing_token": self.consumer_fence,
            "outbox_id": self.outbox_id,
            "outbox_fence": self.outbox_fence,
            "lease_owner": self.lease_owner or self.worker_id,
            "idempotency_key": self.idempotency_key,
            "correlation_id": self.correlation_id,
            "causation_id": self.causation_id,
            "policy_generation": int(self.policy_generation),
            "deadline": self.deadline,
            "cancelled": self.cancelled(),
            "policy_context_source": (
                (self.policy_context or {}).get("source")
                if isinstance(self.policy_context, Mapping)
                else None
            ),
        }


# Backward-compatible name used by Round 5 tests and domain consumers.
DeliveryContext = ExecutionContext


def make_execution_context(
    *,
    event_id: str,
    consumer_id: str,
    worker_id: str,
    consumer_fence: int,
    outbox_fence: int | None = None,
    outbox_id: int | None = None,
    lease_owner: str | None = None,
    idempotency_key: str = "",
    correlation_id: str | None = None,
    causation_id: str | None = None,
    policy_context: Mapping[str, Any] | None = None,
    policy_generation: int = 0,
    deadline: float | None = None,
    lease_seconds: float = 30.0,
    claim_alive: Callable[[], bool] | None = None,
    policy_alive: Callable[[], bool] | None = None,
    outbox_alive: Callable[[], bool] | None = None,
    cancel_token: CancelToken | None = None,
    run_protected: Callable[[UowEffect], Any] | None = None,
    group: str = "default",
    sequence: int = 0,
    require_outbox_ownership: bool = False,
) -> ExecutionContext:
    """Factory — builds a fenced context with a shared cancel token."""
    initial_deadline = (
        float(deadline) if deadline is not None else (time.time() + float(lease_seconds))
    )
    return ExecutionContext(
        event_id=str(event_id),
        consumer_id=str(consumer_id),
        worker_id=str(worker_id),
        consumer_fence=int(consumer_fence),
        outbox_fence=int(outbox_fence) if outbox_fence is not None else None,
        outbox_id=int(outbox_id) if outbox_id is not None else None,
        lease_owner=str(lease_owner or worker_id),
        idempotency_key=str(idempotency_key or ""),
        correlation_id=correlation_id,
        causation_id=causation_id,
        policy_context=dict(policy_context) if isinstance(policy_context, Mapping) else None,
        policy_generation=int(policy_generation),
        deadline_box=DeadlineBox(at=initial_deadline),
        cancel_token=cancel_token or CancelToken(),
        _claim_alive=claim_alive,
        _policy_alive=policy_alive,
        _outbox_alive=outbox_alive,
        _run_protected=run_protected,
        group=str(group or "default"),
        sequence=int(sequence or 0),
        require_outbox_ownership=bool(require_outbox_ownership),
    )
