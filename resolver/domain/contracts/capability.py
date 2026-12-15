"""Capability honesty contracts — forbid advertising IDs that did not run.

JARVIS 3.0 Phase 2 (P2-A): `features_extended` may list an ID only when that
capability actually ran. Unavailable panels use FeatureRunRecord with
`ran=False` and are omitted from `features_extended`.
"""
from __future__ import annotations

from typing import Any, Iterable, Literal, Mapping, MutableMapping, NotRequired, TypedDict

AuthorityKind = Literal["none", "admission"]
EvidenceClass = Literal[
    "synthetic",
    "hermetic",
    "observed",
    "enrolled",
    "unavailable",
    "policy",
    "unknown",
]


class FeatureRunRecord(TypedDict):
    """One capability attempt on a façade response."""

    id: str
    ran: bool
    unavailable: bool
    authority: AuthorityKind
    evidence_class: EvidenceClass
    detail: NotRequired[str]


class CapabilityStamp(TypedDict):
    """Aggregate honesty stamp for a façade payload."""

    features_extended: list[str]
    feature_runs: list[FeatureRunRecord]


def feature_run_record(
    feature_id: str,
    *,
    ran: bool,
    unavailable: bool | None = None,
    authority: AuthorityKind = "none",
    evidence_class: EvidenceClass | None = None,
    detail: str | None = None,
) -> FeatureRunRecord:
    """Build a FeatureRunRecord. ID-without-run is represented as ran=False."""
    fid = str(feature_id or "").strip()
    if not fid:
        raise ValueError("feature_id_required")
    if ran and unavailable is True:
        raise ValueError("ran_cannot_be_unavailable")
    unavail = (not ran) if unavailable is None else bool(unavailable)
    if ran and unavail:
        raise ValueError("ran_cannot_be_unavailable")
    ev: EvidenceClass
    if evidence_class is not None:
        ev = evidence_class
    elif unavail:
        ev = "unavailable"
    elif ran:
        ev = "observed"
    else:
        ev = "unknown"
    out: FeatureRunRecord = {
        "id": fid,
        "ran": bool(ran),
        "unavailable": bool(unavail),
        "authority": authority if authority in ("none", "admission") else "none",
        "evidence_class": ev,
    }
    if detail:
        out["detail"] = str(detail)
    return out


def features_extended_from_runs(runs: Iterable[Mapping[str, Any]] | None) -> list[str]:
    """Return IDs that ran. Never includes ran=False / unavailable stubs."""
    out: list[str] = []
    seen: set[str] = set()
    for row in runs or []:
        if not isinstance(row, Mapping):
            continue
        if row.get("ran") is not True:
            continue
        if row.get("unavailable") is True:
            continue
        fid = str(row.get("id") or "").strip()
        if not fid or fid in seen:
            continue
        seen.add(fid)
        out.append(fid)
    return out


def capability_stamp(runs: Iterable[Mapping[str, Any]] | None) -> CapabilityStamp:
    """Aggregate runs into a stamp. features_extended is ran-only."""
    records: list[FeatureRunRecord] = []
    for row in runs or []:
        if not isinstance(row, Mapping):
            continue
        fid = str(row.get("id") or "").strip()
        if not fid:
            continue
        records.append(
            feature_run_record(
                fid,
                ran=row.get("ran") is True,
                unavailable=row.get("unavailable"),
                authority=("admission" if row.get("authority") == "admission" else "none"),
                evidence_class=row.get("evidence_class"),  # type: ignore[arg-type]
                detail=row.get("detail") if isinstance(row.get("detail"), str) else None,
            )
        )
    return {
        "features_extended": features_extended_from_runs(records),
        "feature_runs": records,
    }


def panel_ran(panel: Any) -> bool:
    """True when a panel payload represents a real run (not unavailable stub)."""
    if not isinstance(panel, Mapping):
        return False
    status = str(panel.get("status") or "").strip().lower()
    if status in {"unavailable", "missing", "not_run", "skipped"}:
        return False
    if panel.get("unavailable") is True:
        return False
    if panel.get("ran") is False:
        return False
    return True


def apply_capability_stamp(
    payload: MutableMapping[str, Any],
    runs: Iterable[Mapping[str, Any]] | None,
) -> MutableMapping[str, Any]:
    """Write features_extended + feature_runs onto a façade payload."""
    stamp = capability_stamp(runs)
    payload["features_extended"] = list(stamp["features_extended"])
    payload["feature_runs"] = list(stamp["feature_runs"])
    return payload


def forbid_id_without_run(payload: Mapping[str, Any]) -> list[str]:
    """Return violation codes if features_extended lists an ID that did not run."""
    extended = payload.get("features_extended") or []
    if not isinstance(extended, list):
        return ["features_extended_not_list"]
    runs = payload.get("feature_runs") or []
    ran_ids = {
        str(r.get("id"))
        for r in runs
        if isinstance(r, Mapping) and r.get("ran") is True and r.get("unavailable") is not True
    }
    violations: list[str] = []
    for fid in extended:
        sid = str(fid)
        if sid not in ran_ids:
            violations.append(f"id_without_run:{sid}")
    return violations


def capability_feature_run(
    feature_id: str, *, ran: bool, detail: str | None = None
) -> FeatureRunRecord:
    """Flatten-safe façade helper — single definition for all use_cases."""
    return feature_run_record(
        feature_id,
        ran=ran,
        unavailable=not ran,
        authority="none",
        evidence_class="observed" if ran else "unavailable",
        detail=detail,
    )


def capability_apply_stamp(
    payload: MutableMapping[str, Any], runs: Iterable[Mapping[str, Any]] | None
) -> MutableMapping[str, Any]:
    """Flatten-safe apply — single definition for all use_cases."""
    return apply_capability_stamp(payload, runs)


def capability_panel_ran(panel: Any) -> bool:
    """Flatten-safe panel probe — single definition for all use_cases."""
    return panel_ran(panel)
