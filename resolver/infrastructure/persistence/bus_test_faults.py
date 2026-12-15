"""Test-only fault injection adapter — not part of production UoW (ARCH-005).

Wraps a protected write port so hermetic fixtures can force mid-UoW ownership
loss without exposing ``inject_test_fault`` on the production port surface.
"""
from __future__ import annotations

import time
from typing import Any, Mapping


class FaultInjectingPort:
    """Adapter around the fenced port; enabled only when tests opt in."""

    def __init__(self, inner: Any, *, enabled: bool = True):
        self._inner = inner
        self._enabled = bool(enabled)

    @property
    def db(self) -> Any:  # noqa: ANN401
        return self._inner.db

    def apply_projection(
        self,
        name: str,
        event: Mapping[str, Any],
        *,
        effect_overlay: Mapping[str, Any] | None = None,
    ) -> Mapping[str, Any]:
        return self._inner.apply_projection(
            name, event, effect_overlay=effect_overlay
        )

    def noop_outcome(self, *, reason: str = "noop") -> Mapping[str, Any]:
        return self._inner.noop_outcome(reason=reason)

    def fail_outcome(self, *, status: str = "business_failed") -> Mapping[str, Any]:
        return self._inner.fail_outcome(status=status)

    def inject_test_fault(self, kind: str) -> None:
        if not self._enabled:
            raise RuntimeError("test_faults_disabled")
        db = getattr(self._inner, "_db", None)
        ctx = getattr(self._inner, "_ctx", None)
        if db is None:
            raise RuntimeError("test_fault_requires_port_db")
        now = time.time()
        if kind == "expire_ownership":
            db.execute(
                "UPDATE bus_outbox SET lease_expires_at=?, claimed_by=? "
                "WHERE status='processing'",
                (now - 10.0, "stolen"),
            )
            db.execute(
                "UPDATE bus_consumer_claims SET lease_expires_at=? "
                "WHERE status='processing'",
                (now - 10.0,),
            )
        elif kind == "drop_outbox_ownership":
            if ctx is None or getattr(ctx, "outbox_id", None) is None:
                raise RuntimeError("drop_outbox_requires_ctx")
            db.execute(
                "UPDATE bus_outbox SET claimed_by=NULL, fencing_token=0 "
                "WHERE outbox_id=?",
                (int(ctx.outbox_id),),
            )
        else:
            raise ValueError(f"unknown_test_fault:{kind}")
