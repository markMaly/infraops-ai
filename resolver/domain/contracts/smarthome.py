"""JARVIS 3.0 Phase 9 — smart-home observe contracts (RO only).

Actuation remains blocked. Non-Fibaro families are scaffold/unavailable until
real adapters exist — never invent online. Test doubles implement ports.
"""
from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Sequence

SMARTHOME_SCHEMA_VERSION = "jarvis-smarthome-v1"

Authority = Literal["none"]
EvidenceClass = Literal[
    "synthetic",
    "hermetic",
    "observed",
    "enrolled",
    "unavailable",
    "policy",
    "unknown",
]
AdapterStatus = Literal[
    "observe_adapter",
    "observe_stub",
    "scaffold",
    "unavailable",
    "blocked",
]
FamilyAvailability = Literal[
    "observed",
    "enrolled",
    "scaffold",
    "unavailable",
    "blocked",
]
DependencyCauseKind = Literal[
    "wireless_ap_unavailable",
    "integration_failed",
    "device_unavailable_with_healthy_ap",
    "unknown",
]

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_EVIDENCE = frozenset(
    ("synthetic", "hermetic", "observed", "enrolled", "unavailable", "policy", "unknown")
)
_ADAPTER = frozenset(
    ("observe_adapter", "observe_stub", "scaffold", "unavailable", "blocked")
)
_AVAIL = frozenset(("observed", "enrolled", "scaffold", "unavailable", "blocked"))
_CAUSE = frozenset(
    (
        "wireless_ap_unavailable",
        "integration_failed",
        "device_unavailable_with_healthy_ap",
        "unknown",
    )
)

# Catalog honesty — only Fibaro has a live observe adapter substrate.
LIVE_OBSERVE_FAMILIES: frozenset[str] = frozenset({"fibaro"})
SCAFFOLD_FAMILIES: frozenset[str] = frozenset(
    {
        "hue",
        "philips_hue",
        "nanoleaf",
        "tapo",
        "nuki",
        "netatmo",
        "homebridge",
        "samsung_tv",
        "hdhomerun",
    }
)
ACTUATION_BLOCKED_FAMILIES: frozenset[str] = LIVE_OBSERVE_FAMILIES | SCAFFOLD_FAMILIES


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _require_id(name: str, value: str) -> str:
    text = str(value or "").strip()
    if not text or not _ID.fullmatch(text):
        raise ValueError(f"{name}_invalid")
    return text


def _require_nonempty(name: str, value: str, *, max_len: int = 512) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{name}_required")
    if len(text) > max_len:
        raise ValueError(f"{name}_too_long")
    return text


def _require_evidence_class(value: str) -> EvidenceClass:
    if value not in _EVIDENCE:
        raise ValueError("evidence_class_invalid")
    return value  # type: ignore[return-value]


def _require_adapter_status(value: str) -> AdapterStatus:
    if value not in _ADAPTER:
        raise ValueError("adapter_status_invalid")
    return value  # type: ignore[return-value]


def _require_availability(value: str) -> FamilyAvailability:
    if value not in _AVAIL:
        raise ValueError("availability_invalid")
    return value  # type: ignore[return-value]


def _require_cause(value: str) -> DependencyCauseKind:
    if value not in _CAUSE:
        raise ValueError("dependency_cause_invalid")
    return value  # type: ignore[return-value]


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:
        raise ValueError("timestamp_invalid")
    return stamp


@dataclass(frozen=True)
class SmartHomeFailure:
    """Typed failure — never silent empty success."""

    code: str
    message: str
    retryable: bool = False
    detail: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "code", _require_nonempty("code", self.code, max_len=128))
        object.__setattr__(
            self, "message", _require_nonempty("message", self.message, max_len=1024)
        )


@dataclass(frozen=True)
class SmartHomeDeviceSnapshot:
    """Read-only device observation — never actuation."""

    id: str
    family: str
    device_id: str
    status: str
    availability: FamilyAvailability
    adapter_status: AdapterStatus
    battery_percent: float | None = None
    observed_at: float = field(default_factory=time.time)
    evidence_class: EvidenceClass = "hermetic"
    live_adapter: bool = False
    actuation_blocked: bool = True
    physical_writes: bool = False
    automatic_write: bool = False
    authority: Authority = "none"
    invented_data: bool = False
    schema_version: str = SMARTHOME_SCHEMA_VERSION
    failure: SmartHomeFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "family", _require_nonempty("family", self.family, max_len=64))
        object.__setattr__(self, "device_id", _require_id("device_id", self.device_id))
        object.__setattr__(self, "status", _require_nonempty("status", self.status, max_len=64))
        object.__setattr__(self, "availability", _require_availability(self.availability))
        object.__setattr__(self, "adapter_status", _require_adapter_status(self.adapter_status))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.battery_percent is not None:
            pct = float(self.battery_percent)
            if pct != pct or not (0.0 <= pct <= 100.0):
                raise ValueError("battery_percent_invalid")
            object.__setattr__(self, "battery_percent", pct)
        if self.authority != "none":
            raise ValueError("smarthome_authority_must_be_none")
        if self.physical_writes or self.automatic_write:
            raise ValueError("smarthome_physical_writes_forbidden")
        if not self.actuation_blocked:
            raise ValueError("smarthome_actuation_must_remain_blocked")
        if self.invented_data:
            raise ValueError("invented_data_forbidden")
        family = self.family.lower()
        if family in LIVE_OBSERVE_FAMILIES:
            if self.adapter_status not in ("observe_adapter", "unavailable", "blocked"):
                raise ValueError("fibaro_adapter_status_invalid")
        elif family in SCAFFOLD_FAMILIES:
            if self.live_adapter:
                raise ValueError("scaffold_family_cannot_claim_live_adapter")
            if self.availability == "observed" and self.adapter_status == "observe_adapter":
                raise ValueError("scaffold_family_cannot_invent_online")
            if self.adapter_status not in ("observe_stub", "scaffold", "unavailable", "blocked"):
                raise ValueError("scaffold_adapter_status_invalid")
        if self.schema_version != SMARTHOME_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class SmartHomeDependencySignal:
    """Correlate smart-home outage to AP/network observe — or unknown."""

    id: str
    site: str
    device_id: str
    depends_on: str
    cause_kind: DependencyCauseKind
    recovery_contract: str
    evidence_ids: tuple[str, ...] = ()
    open_independent_incident: bool = True
    observed_at: float = field(default_factory=time.time)
    evidence_class: EvidenceClass = "hermetic"
    automatic_device_restart: bool = False
    authority: Authority = "none"
    physical_writes: bool = False
    schema_version: str = SMARTHOME_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "site", _require_nonempty("site", self.site, max_len=64))
        object.__setattr__(self, "device_id", _require_id("device_id", self.device_id))
        object.__setattr__(self, "depends_on", _require_id("depends_on", self.depends_on))
        object.__setattr__(self, "cause_kind", _require_cause(self.cause_kind))
        object.__setattr__(
            self,
            "recovery_contract",
            _require_nonempty("recovery_contract", self.recovery_contract, max_len=64),
        )
        ids: list[str] = []
        for item in self.evidence_ids:
            ids.append(_require_id("evidence_id", item))
            if len(ids) > 32:
                raise ValueError("evidence_ids_too_many")
        object.__setattr__(self, "evidence_ids", tuple(ids))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.authority != "none":
            raise ValueError("smarthome_authority_must_be_none")
        if self.physical_writes or self.automatic_device_restart:
            raise ValueError("smarthome_restart_forbidden")
        if self.cause_kind != "unknown" and not self.evidence_ids:
            raise ValueError("dependency_cause_requires_evidence")
        if self.schema_version != SMARTHOME_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


@dataclass(frozen=True)
class SmartHomeFamilyHonesty:
    """Per-family honesty row for dashboards / matrix."""

    family: str
    adapter_status: AdapterStatus
    availability: FamilyAvailability
    live_adapter: bool
    writes: Literal["unsupported"] = "unsupported"
    actuation_blocked: bool = True
    locks_cameras_blocked: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "family", _require_nonempty("family", self.family, max_len=64))
        object.__setattr__(self, "adapter_status", _require_adapter_status(self.adapter_status))
        object.__setattr__(self, "availability", _require_availability(self.availability))
        if self.writes != "unsupported":
            raise ValueError("smarthome_writes_must_be_unsupported")
        if not self.actuation_blocked or not self.locks_cameras_blocked:
            raise ValueError("smarthome_actuation_must_remain_blocked")
        family = self.family.lower()
        if family in SCAFFOLD_FAMILIES and self.live_adapter:
            raise ValueError("scaffold_family_cannot_claim_live_adapter")


def family_honesty_matrix(
    *,
    fibaro_enrolled: bool = False,
    fibaro_live: bool = False,
) -> tuple[SmartHomeFamilyHonesty, ...]:
    """Honesty matrix — Fibaro enrolled/live only with DB evidence; others scaffold."""
    if fibaro_enrolled:
        fibaro = SmartHomeFamilyHonesty(
            family="fibaro",
            adapter_status="observe_adapter",
            availability="enrolled",
            live_adapter=bool(fibaro_live),
        )
    else:
        fibaro = SmartHomeFamilyHonesty(
            family="fibaro",
            adapter_status="unavailable",
            availability="unavailable",
            live_adapter=False,
        )
    rows: list[SmartHomeFamilyHonesty] = [fibaro]
    for family in sorted(SCAFFOLD_FAMILIES - {"philips_hue"}):
        rows.append(
            SmartHomeFamilyHonesty(
                family=family,
                adapter_status="scaffold",
                availability="scaffold",
                live_adapter=False,
            )
        )
    return tuple(rows)


def new_device_snapshot_id() -> str:
    return _new_id("shd")


def new_dependency_signal_id() -> str:
    return _new_id("shdep")
