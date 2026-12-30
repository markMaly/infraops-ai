"""Twin defect registry — hermetic regression catalog (P2-I style).

Each defect has id, RCA note, and a regression predicate name used by tests.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

DefectSeverity = Literal["P0", "P1", "P2", "P3"]


@dataclass(frozen=True)
class TwinDefect:
    id: str
    title: str
    severity: DefectSeverity
    rca: str
    regression: str
    status: str = "open"  # open | fixed_hermetic | verified_live


TWIN_DEFECT_REGISTRY: tuple[TwinDefect, ...] = (
    TwinDefect(
        id="TWIN-001",
        title="Physical attachment never auto-verified from inferred links",
        severity="P0",
        rca="Inferred/neighbor confidence must not set physical_attachment_verified=True.",
        regression="test_inferred_link_cannot_claim_physical_verified",
        status="fixed_hermetic",
    ),
    TwinDefect(
        id="TWIN-002",
        title="Twin blast radius must not request physical writes",
        severity="P0",
        rca="BlastRadiusResult.physical_writes is hard-false; scenarios stay simulation_only.",
        regression="test_scenarios_never_authorize_physical_or_admission",
        status="fixed_hermetic",
    ),
    TwinDefect(
        id="TWIN-003",
        title="Event rebuild must page via iter_since without silent clamp loss",
        severity="P1",
        rca="Rebuild consumes full iter_since stream; applied count equals injected events.",
        regression="test_rebuild_10k_events_no_silent_clamp",
        status="fixed_hermetic",
    ),
    TwinDefect(
        id="TWIN-004",
        title="Fidelity must not invent enrollment/fencing green",
        severity="P1",
        rca="Missing/unknown telemetry never raises twin healthy→verified enrollment.",
        regression="test_fidelity_never_invents_enrollment_green",
        status="fixed_hermetic",
    ),
    TwinDefect(
        id="TWIN-005",
        title="Policy gate: twin advise intent cannot unlock physical writes",
        severity="P0",
        rca="evaluate_and_enforce with physical_writes_requested from twin evidence fails closed.",
        regression="test_twin_evidence_cannot_unlock_physical_writes",
        status="fixed_hermetic",
    ),
)


def defect_snapshot() -> dict[str, object]:
    return {
        "defects": [
            {
                "id": d.id,
                "title": d.title,
                "severity": d.severity,
                "rca": d.rca,
                "regression": d.regression,
                "status": d.status,
            }
            for d in TWIN_DEFECT_REGISTRY
        ],
        "open_p0_p1": sum(
            1
            for d in TWIN_DEFECT_REGISTRY
            if d.severity in ("P0", "P1") and d.status == "open"
        ),
        "authority": "none",
        "physical_writes": False,
    }
