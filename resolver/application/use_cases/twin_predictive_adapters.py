"""DEPENDENCY_BLOCKED adapters for twin-gated Phase 4 predictive surfaces.

Phase 3 PR #31 contracts are not on main. These adapters refuse fabricated
forecasts and never authorize physical execution. READY memory paths live
elsewhere; do not call these for non-twin work.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Mapping

from resolver.domain.contracts.memory import (
    TWIN_DEPENDENCY_REASON,
    TWIN_DEPENDENT_PREDICTIVE_SURFACES,
    PredictiveSurfaceStatus,
    twin_dependent_predictive_statuses,
)


class TwinDependencyBlocked(RuntimeError):
    """Raised when a twin-gated predictive surface is invoked without #31 contracts."""

    def __init__(self, surface: str, *, reason: str = TWIN_DEPENDENCY_REASON):
        self.surface = surface
        self.reason = reason
        super().__init__(f"{surface}: {reason}")


@dataclass(frozen=True)
class TwinPredictiveRefusal:
    """Structured refusal — never a forecast payload."""

    surface: str
    status: str
    reason: str
    observed_at: float
    authority: str = "none"
    authorizes_physical_execution: bool = False
    invented_data: bool = False
    forecast: None = None
    confidence: None = None


def _refuse(surface: str, *, now: float | None = None) -> TwinPredictiveRefusal:
    if surface not in TWIN_DEPENDENT_PREDICTIVE_SURFACES:
        raise ValueError(f"unknown_twin_predictive_surface:{surface}")
    stamp = time.time() if now is None else float(now)
    return TwinPredictiveRefusal(
        surface=surface,
        status="DEPENDENCY_BLOCKED",
        reason=TWIN_DEPENDENCY_REASON,
        observed_at=stamp,
    )


class TwinPredictiveAdapter:
    """Fail-closed façade for twin-dependent predictive APIs until #31 lands."""

    def readiness(self, now: float | None = None) -> tuple[PredictiveSurfaceStatus, ...]:
        return twin_dependent_predictive_statuses(now=now)

    def topology_cascade_forecast(
        self,
        *_args: Any,
        now: float | None = None,
        raise_on_block: bool = False,
        **_kwargs: Any,
    ) -> TwinPredictiveRefusal:
        return self._blocked("topology_cascade_forecast", now=now, raise_on_block=raise_on_block)

    def live_twin_recurrence_prediction(
        self,
        *_args: Any,
        now: float | None = None,
        raise_on_block: bool = False,
        **_kwargs: Any,
    ) -> TwinPredictiveRefusal:
        return self._blocked(
            "live_twin_recurrence_prediction", now=now, raise_on_block=raise_on_block
        )

    def capacity_impact_via_twin_graph(
        self,
        *_args: Any,
        now: float | None = None,
        raise_on_block: bool = False,
        **_kwargs: Any,
    ) -> TwinPredictiveRefusal:
        return self._blocked(
            "capacity_impact_via_twin_graph", now=now, raise_on_block=raise_on_block
        )

    def cross_site_blast_radius_forecast(
        self,
        *_args: Any,
        now: float | None = None,
        raise_on_block: bool = False,
        **_kwargs: Any,
    ) -> TwinPredictiveRefusal:
        return self._blocked(
            "cross_site_blast_radius_forecast", now=now, raise_on_block=raise_on_block
        )

    def invoke(
        self,
        surface: str,
        *,
        now: float | None = None,
        raise_on_block: bool = False,
        **_kwargs: Any,
    ) -> TwinPredictiveRefusal:
        return self._blocked(surface, now=now, raise_on_block=raise_on_block)

    def _blocked(
        self, surface: str, *, now: float | None, raise_on_block: bool
    ) -> TwinPredictiveRefusal:
        if raise_on_block:
            raise TwinDependencyBlocked(surface)
        return _refuse(surface, now=now)


def twin_predictive_adapter_honesty() -> Mapping[str, str]:
    return {
        surface: "DEPENDENCY_BLOCKED"
        for surface in TWIN_DEPENDENT_PREDICTIVE_SURFACES
    }


def assert_no_fabricated_twin_forecast(payload: Mapping[str, Any] | TwinPredictiveRefusal) -> None:
    """Guard for callers — refuse any twin forecast that claims invented confidence."""
    if isinstance(payload, TwinPredictiveRefusal):
        if payload.status != "DEPENDENCY_BLOCKED":
            raise ValueError("twin_refusal_status_invalid")
        if payload.forecast is not None or payload.confidence is not None:
            raise ValueError("fabricated_twin_forecast_forbidden")
        if payload.authorizes_physical_execution or payload.invented_data:
            raise ValueError("twin_adapter_physical_or_invented_forbidden")
        return
    raise ValueError("twin_forecast_must_be_refusal_until_contracts")
