"""Pure helpers mapping rca_engine / root_cause output → causal RCA reads."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from resolver.domain.contracts.incident_ops import CausalRCARead, new_causal_rca_id

# Map hypothesis kinds to operator-facing layers (causal, not stamp-only).
_LAYER_FOR_HYPOTHESIS: Mapping[str, str] = {
    "dns_path_failure": "network",
    "primary_wan_failure": "network",
    "physical_link_failure": "network",
    "administrative_link_state": "network",
    "integration_dependency_failure": "smarthome",
    "upstream_dependency_failure": "dependency",
    "origin_failure": "edge",
    "public_dns_failure": "edge",
    "tls_failure": "security",
    "storage_health_failure": "storage",
    "capacity_pressure": "capacity",
    "memory_pressure": "host",
    "process_crash": "host",
    "cpu_pressure": "host",
    "storage_io": "storage",
    "authentication_failure": "security",
    "configuration_change_candidate": "config",
}


def _layer_for(hypothesis: str) -> str:
    return _LAYER_FOR_HYPOTHESIS.get(hypothesis, "unknown")


def causal_reads_from_assessment(
    incident_id: str,
    assessment: Mapping[str, Any] | None,
    *,
    evidence_ids: Sequence[str] | None = None,
    now: float | None = None,
) -> tuple[CausalRCARead, ...]:
    """Build causal RCA reads with cause/layer fields from engine assessment."""
    if not isinstance(assessment, Mapping):
        return ()
    hypotheses = assessment.get("hypotheses")
    if not isinstance(hypotheses, list):
        return ()
    evidence = tuple(evidence_ids or ())
    out: list[CausalRCARead] = []
    for row in hypotheses[:10]:
        if not isinstance(row, Mapping):
            continue
        hypothesis = str(row.get("hypothesis") or "").strip()
        if not hypothesis:
            continue
        sources = row.get("evidence_sources") or ()
        row_evidence = evidence
        if not row_evidence and isinstance(sources, Sequence) and not isinstance(sources, (str, bytes)):
            row_evidence = tuple(f"src:{s}" for s in sources if str(s).strip())
        claim_kind = "hypothesis"
        confirmed = bool(row.get("confirmed"))
        if confirmed and row_evidence:
            claim_kind = "confirmed"
        elif not row_evidence:
            claim_kind = "unknown"
            confirmed = False
        confidence = None
        score = row.get("score")
        if type(score) in (int, float) and row_evidence:
            # Ordinal scores → bounded confidence; never invent without evidence.
            confidence = min(1.0, max(0.0, float(score) / 5.0))
        out.append(
            CausalRCARead(
                id=new_causal_rca_id(),
                incident_id=incident_id,
                cause=hypothesis,
                layer=_layer_for(hypothesis),
                hypothesis=hypothesis,
                claim_kind=claim_kind,  # type: ignore[arg-type]
                evidence_ids=row_evidence,
                confidence=confidence,
                confirmed=confirmed,
                observed_at=now,
                evidence_class="hermetic" if row_evidence else "unavailable",
            )
        )
    return tuple(out)
