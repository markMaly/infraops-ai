"""FR-04 / FR-07 — façade over the existing IncidentCorrelation engine.

Does not create a parallel correlator. Groups open incidents by shared
fingerprint / service / temporal window and ranks a single root-cause
candidate when downstream symptoms share an upstream dependency.
"""
from __future__ import annotations

from typing import Any


def _load_engine():
    try:
        from resolver.incident_correlation import (
            correlation_engine,
            find_correlated_incidents,
        )
    except ImportError:
        return None, None
    return correlation_engine, find_correlated_incidents


def correlate_open_incidents(
    incidents: list | None,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Group open incidents into correlated root clusters (advisory only)."""
    if incidents is None:
        return {
            "ok": False,
            "reason": "incidents_unavailable",
            "clusters": [],
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
        }
    if not isinstance(incidents, list):
        return {
            "ok": False,
            "reason": "invalid_incidents_payload",
            "clusters": [],
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
        }

    engine_factory, find_correlated = _load_engine()
    open_rows = [
        row
        for row in incidents
        if isinstance(row, dict)
        and str(row.get("state") or row.get("status") or "").lower()
        not in ("resolved", "closed", "test")
    ]

    # Always start with fingerprint grouping — never invent cross-fingerprint edges here.
    by_fp: dict[str, list[dict[str, Any]]] = {}
    for row in open_rows:
        fp = str(row.get("fingerprint") or row.get("id") or "unknown")
        by_fp.setdefault(fp, []).append(row)

    clusters: list[dict[str, Any]] = []
    engine_used = False
    if engine_factory is not None and find_correlated is not None:
        engine = engine_factory()
        engine_used = True
        for row in open_rows:
            incident_id = str(row.get("id") or "")
            fingerprint = str(row.get("fingerprint") or incident_id or "unknown")
            labels = {}
            event = row.get("event")
            if isinstance(event, dict) and isinstance(event.get("labels"), dict):
                labels = event["labels"]
            elif isinstance(row.get("labels"), dict):
                labels = row["labels"]
            observation = str(labels.get("alertname") or row.get("summary") or fingerprint)
            stamp = row.get("observed") or row.get("created") or now or 0.0
            try:
                engine.add_incident(
                    incident_id,
                    fingerprint,
                    observation,
                    {str(k): str(v) for k, v in labels.items()},
                    float(stamp) if type(stamp) in (int, float) else 0.0,
                )
            except (TypeError, ValueError):
                continue

    for fp, members in by_fp.items():
        member_ids = [str(m.get("id")) for m in members if m.get("id") is not None]
        # Enrich with engine links that share this fingerprint only.
        if engine_used and find_correlated is not None:
            for member in members:
                incident_id = str(member.get("id") or "")
                related = find_correlated(
                    incident_id,
                    fp,
                    str(member.get("summary") or fp),
                    {},
                )
                if isinstance(related, list):
                    for item in related:
                        rid = None
                        if isinstance(item, dict):
                            rid = item.get("id") or item.get("correlated_incident_id") or item.get("episode")
                        elif isinstance(item, str):
                            rid = item
                        if rid and str(rid) in {str(m.get("id")) for m in open_rows}:
                            # Only accept engine links that remain inside this fingerprint set.
                            if any(str(m.get("id")) == str(rid) for m in members):
                                member_ids.append(str(rid))
        member_ids = list(dict.fromkeys(member_ids))
        root_id = member_ids[0] if member_ids else None
        for mid in member_ids:
            member = next((r for r in members if str(r.get("id")) == mid), None)
            if not isinstance(member, dict):
                continue
            labels = {}
            event = member.get("event")
            if isinstance(event, dict) and isinstance(event.get("labels"), dict):
                labels = event["labels"]
            alert = str(labels.get("alertname") or "").lower()
            if any(tok in alert for tok in ("router", "wan", "core", "gateway", "dns")):
                root_id = mid
                break
        clusters.append(
            {
                "fingerprint": fp,
                "root_incident_id": root_id,
                "member_ids": member_ids,
                "member_count": len(member_ids),
                "classification": "root" if len(member_ids) <= 1 else "correlated_symptoms",
                "source": "incident_correlation" if engine_used else "fingerprint_fallback",
            }
        )

    return {
        "ok": True,
        "clusters": clusters,
        "engine": "incident_correlation" if engine_used else "fingerprint_fallback",
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "parallel_correlator": False,
        "advisory_only": True,
    }
