"""Recovery domain contracts (no SQLite/HTTP/device SDK imports)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping


@dataclass(frozen=True)
class RecoveryDispatch:
    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str) or len(self.value) != 64:
            raise ValueError("dispatch_must_be_64_hex")
        if any(c not in "0123456789abcdef" for c in self.value):
            raise ValueError("dispatch_must_be_64_hex")


@dataclass(frozen=True)
class FenceToken:
    value: int

    def __post_init__(self) -> None:
        if type(self.value) is not int or self.value < 1:
            raise ValueError("fence_token_invalid")


@dataclass(frozen=True)
class AdmissionDecision:
    allowed: bool
    reason: str
    detail: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class IndependentEvidence:
    ok: bool
    observed: float | None
    source: str
    observed_state: Mapping[str, Any]
    evidence_class: str = "hermetic"  # production|hermetic|synthetic|unknown


@dataclass(frozen=True)
class MutationOutcome:
    status: str
    verified: bool
    reason: str


RESERVATION_STATES = (
    "pre_dispatch",
    "claimed",
    "awaiting_executor_ack",
    "verified",
    "quarantined",
    "released_undispatched",
)


@dataclass(frozen=True)
class ReservationState:
    state: str

    def __post_init__(self) -> None:
        if self.state not in RESERVATION_STATES:
            raise ValueError("reservation_state_invalid")
