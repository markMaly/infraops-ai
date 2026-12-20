"""JARVIS 3.0 Phase 10 — Premium UX & production acceptance contracts.

Honesty rules (non-negotiable):
- ACCEPTED / Final Acceptance / production_go require explicit operator GO.
- Software green, CI, or hermetic READY ≠ ACCEPTED.
- Honesty panels never invent healthy-empty inventory or stamp-as-ran.
- Slice vocabulary for parallel engineering is separate from production honesty.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Sequence

PREMIUM_UX_SCHEMA_VERSION = "jarvis-premium-ux-v1"
# Flatten-safe alias used only inside this module's dataclasses (unique global name).

# Parallel engineering slice vocabulary (full-parallel brief).
SliceStatus = Literal[
    "READY",
    "IN_PROGRESS",
    "DEPENDENCY_BLOCKED",
    "IMPLEMENTED",
    "VERIFIED",
    "ACCEPTED",
]

# Continuous Feature Development honesty vocabulary.
HonestyStatus = Literal[
    "NOT_IMPLEMENTED",
    "PARTIAL",
    "IMPLEMENTED_BUT_NOT_VERIFIED",
    "IMPLEMENTED_AND_VERIFIED",
    "BLOCKED",
]

PanelState = Literal["live", "unavailable", "unknown", "scaffold", "static_fallback"]
PremiumUxAuthorityKind = Literal["none"]

ACCEPTANCE_CRITERION_IDS: tuple[str, ...] = (
    "P10-A1",
    "P10-A2",
    "P10-A3",
    "P10-A4",
    "P10-A5",
    "P10-A6",
    "P10-A7",
    "P10-A8",
)

# Operator-critical Command Center sections — never invent healthy-empty.
HONESTY_PANEL_IDS: tuple[str, ...] = (
    "homepage",
    "incidents",
    "network",
    "smart_home",
    "ai_assistant",
    "safety",
    "feature_status",
    "production_acceptance",
)

# Workstream I — operational screens fed by runtime feature services.
# All are sensitive: presentation must require admin auth for payloads.
OPERATIONAL_SCREEN_IDS: tuple[str, ...] = (
    "digital_twin",
    "incidents",
    "predictions",
    "remediation_simulation",
    "network_health",
    "backup_status",
    "security_posture",
)

_SLICE_STATUSES = frozenset(
    {
        "READY",
        "IN_PROGRESS",
        "DEPENDENCY_BLOCKED",
        "IMPLEMENTED",
        "VERIFIED",
        "ACCEPTED",
    }
)
_HONESTY_STATUSES = frozenset(
    {
        "NOT_IMPLEMENTED",
        "PARTIAL",
        "IMPLEMENTED_BUT_NOT_VERIFIED",
        "IMPLEMENTED_AND_VERIFIED",
        "BLOCKED",
    }
)
_PANEL_STATES = frozenset(
    {"live", "unavailable", "unknown", "scaffold", "static_fallback"}
)


def _require_nonempty(name: str, value: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{name}_required")
    if len(text) > 256:
        raise ValueError(f"{name}_too_long")
    return text


def _require_slice(value: str) -> SliceStatus:
    if value not in _SLICE_STATUSES:
        raise ValueError("slice_status_invalid")
    return value  # type: ignore[return-value]


def _require_honesty(value: str) -> HonestyStatus:
    if value not in _HONESTY_STATUSES:
        raise ValueError("honesty_status_invalid")
    return value  # type: ignore[return-value]


def _require_panel_state(value: str) -> PanelState:
    if value not in _PANEL_STATES:
        raise ValueError("panel_state_invalid")
    return value  # type: ignore[return-value]


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:
        raise ValueError("timestamp_invalid")
    return stamp


@dataclass(frozen=True)
class AcceptanceCriterion:
    """One Phase 10 measurable acceptance criterion (checklist-as-code)."""

    id: str
    title: str
    measure: str
    passed: bool = False
    evidence_class: str = "unavailable"
    detail: str = ""
    schema_version: str = PREMIUM_UX_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_nonempty("id", self.id))
        if self.id not in ACCEPTANCE_CRITERION_IDS:
            raise ValueError("acceptance_criterion_id_unknown")
        object.__setattr__(self, "title", _require_nonempty("title", self.title))
        object.__setattr__(self, "measure", _require_nonempty("measure", self.measure))
        if self.schema_version != PREMIUM_UX_SCHEMA_VERSION:
            raise ValueError("premium_ux_schema_version_mismatch")


@dataclass(frozen=True)
class FeatureStatusRecord:
    """Feature / slice status surface — refuses false production ACCEPTED claims.

    Two ACCEPTED paths:
    - ``hermetic_only=True``: draft-tip hermetic acceptance (CI + tests). Never
      sets operator_go; never claims production Final Acceptance.
    - production path (default): requires ``operator_go`` **and**
      ``honesty_status=IMPLEMENTED_AND_VERIFIED``.
    """

    feature_id: str
    slice_status: SliceStatus
    honesty_status: HonestyStatus
    operator_go: bool = False
    hermetic_only: bool = False
    authority: PremiumUxAuthorityKind = "none"
    phase: int = 10
    detail: str = ""
    blockers: tuple[str, ...] = ()
    schema_version: str = PREMIUM_UX_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "feature_id", _require_nonempty("feature_id", self.feature_id))
        object.__setattr__(self, "slice_status", _require_slice(self.slice_status))
        object.__setattr__(self, "honesty_status", _require_honesty(self.honesty_status))
        if self.authority != "none":
            raise ValueError("premium_ux_authority_must_be_none")
        if self.phase < 1 or self.phase > 10:
            raise ValueError("phase_out_of_range")
        if self.schema_version != PREMIUM_UX_SCHEMA_VERSION:
            raise ValueError("premium_ux_schema_version_mismatch")
        if self.hermetic_only and self.operator_go:
            raise ValueError("hermetic_accepted_cannot_claim_operator_go")
        if self.slice_status == "ACCEPTED":
            if self.hermetic_only:
                # Hermetic ACCEPTED ≠ live / production GO.
                if self.honesty_status not in (
                    "PARTIAL",
                    "IMPLEMENTED_BUT_NOT_VERIFIED",
                ):
                    raise ValueError("hermetic_accepted_honesty_invalid")
            else:
                if not self.operator_go:
                    raise ValueError("accepted_requires_operator_go")
                if self.honesty_status != "IMPLEMENTED_AND_VERIFIED":
                    raise ValueError("accepted_requires_implemented_and_verified")
        if (
            self.honesty_status == "IMPLEMENTED_AND_VERIFIED"
            and self.slice_status == "ACCEPTED"
            and not self.operator_go
            and not self.hermetic_only
        ):
            raise ValueError("accepted_requires_operator_go")


@dataclass(frozen=True)
class OperationalScreen:
    """One Premium UX operational screen bound to a runtime feature service.

    Sensitive by default — never expose via unauthenticated GET. Unavailable /
    unknown when evidence is missing; never invents healthy inventory.
    """

    screen_id: str
    title: str
    state: PanelState
    summary: str
    source_path: str
    error_id: str | None = None
    sensitive: bool = True
    invents_inventory: bool = False
    invents_healthy_empty: bool = False
    physical_writes: bool = False
    authority: PremiumUxAuthorityKind = "none"
    detail: Mapping[str, Any] = field(default_factory=dict)
    schema_version: str = PREMIUM_UX_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "screen_id", _require_nonempty("screen_id", self.screen_id))
        if self.screen_id not in OPERATIONAL_SCREEN_IDS:
            raise ValueError("operational_screen_id_unknown")
        object.__setattr__(self, "title", _require_nonempty("title", self.title))
        object.__setattr__(self, "summary", _require_nonempty("summary", self.summary))
        object.__setattr__(self, "state", _require_panel_state(self.state))
        object.__setattr__(self, "source_path", _require_nonempty("source_path", self.source_path))
        if self.authority != "none":
            raise ValueError("premium_ux_authority_must_be_none")
        if self.physical_writes:
            raise ValueError("operational_screen_physical_writes_forbidden")
        if self.invents_inventory or self.invents_healthy_empty:
            raise ValueError("operational_screen_invention_forbidden")
        if not self.sensitive:
            raise ValueError("operational_screen_must_be_sensitive")
        if self.error_id is not None:
            object.__setattr__(self, "error_id", _require_nonempty("error_id", self.error_id))
        if self.schema_version != PREMIUM_UX_SCHEMA_VERSION:
            raise ValueError("premium_ux_schema_version_mismatch")
        # Frozen dataclass: freeze detail mapping as a plain dict copy.
        object.__setattr__(self, "detail", dict(self.detail or {}))


@dataclass(frozen=True)
class HonestyPanel:
    """Command Center honesty panel — unavailable/unknown are first-class."""

    panel_id: str
    state: PanelState
    title: str
    summary: str
    invents_inventory: bool = False
    invents_healthy_empty: bool = False
    stamp_as_ran: bool = False
    device_count: int | None = None
    authority: PremiumUxAuthorityKind = "none"
    ran: bool = False
    detail: str = ""
    schema_version: str = PREMIUM_UX_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "panel_id", _require_nonempty("panel_id", self.panel_id))
        if self.panel_id not in HONESTY_PANEL_IDS:
            raise ValueError("honesty_panel_id_unknown")
        object.__setattr__(self, "state", _require_panel_state(self.state))
        object.__setattr__(self, "title", _require_nonempty("title", self.title))
        object.__setattr__(self, "summary", _require_nonempty("summary", self.summary))
        if self.authority != "none":
            raise ValueError("premium_ux_authority_must_be_none")
        if self.invents_inventory or self.invents_healthy_empty or self.stamp_as_ran:
            raise ValueError("honesty_panel_invention_forbidden")
        # Scaffold may claim ran when the honesty surface itself executed hermetically.
        if self.state in ("unavailable", "unknown") and self.ran:
            raise ValueError("unavailable_panel_cannot_claim_ran")
        if self.device_count is not None and self.device_count < 0:
            raise ValueError("device_count_invalid")
        if self.state == "static_fallback" and self.device_count is not None:
            # Static catalog rows are not live inventory counts.
            raise ValueError("static_fallback_cannot_claim_live_device_count")
        if self.schema_version != PREMIUM_UX_SCHEMA_VERSION:
            raise ValueError("premium_ux_schema_version_mismatch")


@dataclass(frozen=True)
class ProductionGoNoGo:
    """Operator-facing GO/NO-GO — default NO-GO; software green never flips GO."""

    decision: Literal["GO", "NO_GO"]
    production_go: bool
    final_acceptance: bool
    operator_authorized: bool
    reasons: tuple[str, ...]
    tip_sha: str | None = None
    image_digest: str | None = None
    authority: PremiumUxAuthorityKind = "none"
    generated_at: float = field(default_factory=time.time)
    schema_version: str = PREMIUM_UX_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.decision not in ("GO", "NO_GO"):
            raise ValueError("go_nogo_decision_invalid")
        if self.authority != "none":
            raise ValueError("premium_ux_authority_must_be_none")
        object.__setattr__(self, "generated_at", _ts(self.generated_at))
        if self.schema_version != PREMIUM_UX_SCHEMA_VERSION:
            raise ValueError("premium_ux_schema_version_mismatch")
        # Hard honesty: GO requires operator authorization; never from CI alone.
        if self.decision == "GO":
            if not self.operator_authorized:
                raise ValueError("go_requires_operator_authorization")
            if not self.production_go:
                raise ValueError("go_requires_production_go_true")
            if not self.final_acceptance:
                raise ValueError("go_requires_final_acceptance")
        else:
            if self.production_go:
                raise ValueError("no_go_cannot_claim_production_go")
            if self.final_acceptance:
                raise ValueError("no_go_cannot_claim_final_acceptance")


@dataclass(frozen=True)
class CatalogAuthorityReport:
    """P10-A1 — single DEVICE_CATALOG / section-map authority check."""

    index_ids: tuple[str, ...]
    overhaul_ids: tuple[str, ...]
    identical: bool
    divergences: tuple[str, ...]
    authority: PremiumUxAuthorityKind = "none"
    schema_version: str = PREMIUM_UX_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.authority != "none":
            raise ValueError("premium_ux_authority_must_be_none")
        if self.identical and self.divergences:
            raise ValueError("identical_catalog_cannot_list_divergences")
        if not self.identical and not self.divergences:
            raise ValueError("divergent_catalog_requires_divergences")
        if self.schema_version != PREMIUM_UX_SCHEMA_VERSION:
            raise ValueError("premium_ux_schema_version_mismatch")


def refuse_false_accepted(
    *,
    slice_status: str,
    honesty_status: str,
    operator_go: bool = False,
    hermetic_only: bool = False,
) -> list[str]:
    """Return refusal reasons when production ACCEPTED would be dishonest.

    Hermetic-only ACCEPTED is allowed separately and is not production GO.
    """
    reasons: list[str] = []
    if slice_status != "ACCEPTED":
        return reasons
    if hermetic_only:
        if operator_go:
            reasons.append("hermetic_accepted_cannot_claim_operator_go")
        if honesty_status not in ("PARTIAL", "IMPLEMENTED_BUT_NOT_VERIFIED"):
            reasons.append("hermetic_accepted_honesty_invalid")
        return reasons
    if not operator_go:
        reasons.append("accepted_requires_operator_go")
    if honesty_status != "IMPLEMENTED_AND_VERIFIED":
        reasons.append("accepted_requires_implemented_and_verified")
    return reasons


def default_no_go(*, reasons: Sequence[str] | None = None, tip_sha: str | None = None) -> ProductionGoNoGo:
    """Factory: always NO-GO until operator explicitly authorizes elsewhere."""
    why = tuple(reasons or ("operator_go_not_granted", "phase10_final_acceptance_not_declared"))
    return ProductionGoNoGo(
        decision="NO_GO",
        production_go=False,
        final_acceptance=False,
        operator_authorized=False,
        reasons=why,
        tip_sha=tip_sha,
        image_digest=None,
    )


def criterion_to_dict(row: AcceptanceCriterion) -> dict[str, Any]:
    return {
        "id": row.id,
        "title": row.title,
        "measure": row.measure,
        "passed": bool(row.passed),
        "evidence_class": row.evidence_class,
        "detail": row.detail,
        "schema_version": row.schema_version,
    }


def feature_status_to_dict(row: FeatureStatusRecord) -> dict[str, Any]:
    return {
        "feature_id": row.feature_id,
        "slice_status": row.slice_status,
        "honesty_status": row.honesty_status,
        "operator_go": bool(row.operator_go),
        "hermetic_only": bool(row.hermetic_only),
        "authority": row.authority,
        "phase": row.phase,
        "detail": row.detail,
        "blockers": list(row.blockers),
        "schema_version": row.schema_version,
    }


def honesty_panel_to_dict(row: HonestyPanel) -> dict[str, Any]:
    out: dict[str, Any] = {
        "panel_id": row.panel_id,
        "state": row.state,
        "title": row.title,
        "summary": row.summary,
        "invents_inventory": False,
        "invents_healthy_empty": False,
        "stamp_as_ran": False,
        "authority": row.authority,
        "ran": bool(row.ran),
        "detail": row.detail,
        "schema_version": row.schema_version,
    }
    if row.device_count is not None:
        out["device_count"] = row.device_count
    return out


def operational_screen_to_dict(row: OperationalScreen) -> dict[str, Any]:
    out: dict[str, Any] = {
        "screen_id": row.screen_id,
        "title": row.title,
        "state": row.state,
        "summary": row.summary,
        "source_path": row.source_path,
        "sensitive": True,
        "invents_inventory": False,
        "invents_healthy_empty": False,
        "physical_writes": False,
        "authority": row.authority,
        "detail": dict(row.detail),
        "schema_version": row.schema_version,
    }
    if row.error_id:
        out["error_id"] = row.error_id
    return out


def go_nogo_to_dict(row: ProductionGoNoGo) -> dict[str, Any]:
    return {
        "decision": row.decision,
        "production_go": bool(row.production_go),
        "final_acceptance": bool(row.final_acceptance),
        "operator_authorized": bool(row.operator_authorized),
        "reasons": list(row.reasons),
        "tip_sha": row.tip_sha,
        "image_digest": row.image_digest,
        "authority": row.authority,
        "generated_at": row.generated_at,
        "schema_version": row.schema_version,
    }


def catalog_authority_to_dict(row: CatalogAuthorityReport) -> dict[str, Any]:
    return {
        "index_ids": list(row.index_ids),
        "overhaul_ids": list(row.overhaul_ids),
        "identical": bool(row.identical),
        "divergences": list(row.divergences),
        "authority": row.authority,
        "schema_version": row.schema_version,
    }


# Typed criterion titles — used by checklist-as-code evaluation.
CRITERION_SPECS: Mapping[str, tuple[str, str]] = {
    "P10-A1": (
        "Single UX owner",
        "Index↔overhaul DEVICE_CATALOG / section map identical; drift fails",
    ),
    "P10-A2": (
        "Honest compose",
        "Homepage/Incident/Network/Smart Home/AI show unavailable/unknown — never invent",
    ),
    "P10-A3": (
        "JI consumption",
        "Operator-critical views fetch functional JI paths; stamp-only panels ran:false",
    ),
    "P10-A4": (
        "Playwright contracts",
        "Viewport + section nav + auth + approvals green with INFRAOPS_PLAYWRIGHT=1 evidence",
    ),
    "P10-A5": (
        "CI / Extended",
        "Fail=0; required skip=0; Extended PASS on frozen tip",
    ),
    "P10-A6": (
        "Candidate bind",
        "Image digest rebound to tip; container smoke PASS; Trivy Crit/High=0",
    ),
    "P10-A7": (
        "Safety UX",
        "E-Stop / shadow / physical-write restrictions visible and non-bypassable",
    ),
    "P10-A8": (
        "Release stop ready",
        "All phases PASS + JI verified/blocked + digests bound — still NO-GO without operator GO",
    ),
}
