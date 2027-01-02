"""FR-04 / FR-07 — façade over the existing IncidentCorrelation engine.

**Single API entrypoint for open-incident clustering:** ``correlate_open_incidents``.
Do not call ``resolver.incident_correlation.correlation_engine()`` from HTTP/UI
paths — that process-global singleton is reserved for low-level engine tests and
legacy helpers. This façade always builds a request-local ``IncidentCorrelation``.

Does not create a parallel correlator. Groups open incidents by shared
fingerprint / service / temporal window and ranks a single root-cause
candidate when downstream symptoms share an upstream dependency.

BUG-FR-012: use a request-local engine, pass real labels into
find_correlations_for_incident, and allow cross-fingerprint clusters when the
engine links them.
"""
from __future__ import annotations

import time
from typing import Any

from resolver.domain.incident_labels import (
    labels_for_incident,
    open_incidents,
    safe_correlation_labels,
)

# Documented single entry for API / UI / explanations (R3).
CORRELATION_API_ENTRYPOINT = "resolver.application.use_cases.incident_correlation_facade.correlate_open_incidents"


def _service_of(row: dict[str, Any]) -> str:
    labels = labels_for_incident(row)
    return str(labels.get("service") or labels.get("instance") or labels.get("job") or "")


def _merge_dependency_members(member_ids, open_rows, dependencies):
    """Attach downstream symptoms when an enrolled upstream is also open."""
    by_service = {}
    for row in open_rows:
        service = _service_of(row)
        if service:
            by_service.setdefault(service, []).append(str(row.get("id")))
    merged = list(member_ids)
    member_services = {_service_of(row) for row in open_rows if str(row.get("id")) in set(merged)}
    for service, parents in dependencies.items():
        if not isinstance(parents, list):
            continue
        if service not in member_services and not any(parent in member_services for parent in parents):
            continue
        for parent in parents:
            if parent in member_services or service in member_services:
                merged.extend(by_service.get(service) or [])
                merged.extend(by_service.get(parent) or [])
    return list(dict.fromkeys(item for item in merged if item))


def _collapse_overlapping_clusters(clusters):
    """One primary cluster per overlapping membership. Independent clusters stay separate."""
    collapsed = []
    for cluster in clusters:
        members = set(cluster.get("member_ids") or [])
        host = next((row for row in collapsed if members & set(row.get("member_ids") or [])), None)
        if host is None:
            collapsed.append(cluster)
            continue
        combined = list(dict.fromkeys([*(host.get("member_ids") or []), *(cluster.get("member_ids") or [])]))
        host["member_ids"] = combined
        host["member_count"] = len(combined)
        host["classification"] = "correlated_symptoms" if len(combined) > 1 else host.get("classification")
        host["cross_fingerprint"] = True
    return collapsed


def correlate_open_incidents(
    incidents: list | None,
    *,
    now: float | None = None,
    dependencies: dict | None = None,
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
            "entrypoint": CORRELATION_API_ENTRYPOINT,
        }
    if not isinstance(incidents, list):
        return {
            "ok": False,
            "reason": "invalid_incidents_payload",
            "clusters": [],
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
            "entrypoint": CORRELATION_API_ENTRYPOINT,
        }

    open_rows = open_incidents(incidents)

    by_fp: dict[str, list[dict[str, Any]]] = {}
    for row in open_rows:
        fp = str(row.get("fingerprint") or row.get("id") or "unknown")
        by_fp.setdefault(fp, []).append(row)

    engine = None
    find_related = None
    engine_used = False
    try:
        from resolver.incident_correlation import IncidentCorrelation
    except ImportError:
        IncidentCorrelation = None  # type: ignore[misc, assignment]

    if IncidentCorrelation is not None:
        # Request-local engine — never mutate the process-global singleton (BUG-FR-012).
        engine = IncidentCorrelation()
        engine_used = True
        for row in open_rows:
            incident_id = str(row.get("id") or "")
            fingerprint = str(row.get("fingerprint") or incident_id or "unknown")
            raw_labels = labels_for_incident(row)
            labels = safe_correlation_labels(raw_labels)
            observation = str(raw_labels.get("alertname") or row.get("summary") or fingerprint)
            stamp = row.get("observed") or row.get("created") or now or 0.0
            try:
                engine.add_incident(
                    incident_id,
                    fingerprint,
                    observation,
                    labels,
                    float(stamp) if type(stamp) in (int, float) else 0.0,
                )
            except (TypeError, ValueError):
                continue
        find_related = getattr(engine, "find_correlations_for_incident", None)
        if not callable(find_related):
            find_related = None

    clusters: list[dict[str, Any]] = []
    claimed: set[str] = set()

    # Build clusters; allow cross-fingerprint membership when the engine links them.
    for fp, members in by_fp.items():
        if all(str(m.get("id")) in claimed for m in members if m.get("id") is not None):
            continue
        member_ids = [str(m.get("id")) for m in members if m.get("id") is not None]
        if engine_used and callable(find_related):
            for member in members:
                incident_id = str(member.get("id") or "")
                raw_labels = labels_for_incident(member)
                labels = safe_correlation_labels(raw_labels)
                related = find_related(
                    incident_id,
                    str(member.get("fingerprint") or fp),
                    str(raw_labels.get("alertname") or member.get("summary") or fp),
                    labels,
                    float(now) if type(now) in (int, float) else time.time(),
                )
                if not isinstance(related, list):
                    continue
                for item in related:
                    rid = None
                    reason = ""
                    strategy = ""
                    if isinstance(item, dict):
                        rid = item.get("id") or item.get("correlated_incident_id") or item.get("episode")
                        reason = str(item.get("reason") or "")
                        strategy = str(item.get("strategy") or "")
                    elif isinstance(item, str):
                        rid = item
                    if rid is None:
                        continue
                    # Temporal proximity alone is not enough to merge independent failures.
                    temporal_only = "Temporal clustering" in reason and "depends on" not in reason and "Same service" not in reason
                    if temporal_only and "dependency" not in strategy.lower():
                        continue
                    rid_s = str(rid)
                    if any(str(r.get("id")) == rid_s for r in open_rows):
                        member_ids.append(rid_s)
        if isinstance(dependencies, dict):
            member_ids = _merge_dependency_members(member_ids, open_rows, dependencies)
        member_ids = list(dict.fromkeys(member_ids))
        for mid in member_ids:
            claimed.add(mid)
        root_id = member_ids[0] if member_ids else None
        for mid in member_ids:
            member = next((r for r in open_rows if str(r.get("id")) == mid), None)
            if not isinstance(member, dict):
                continue
            labels = labels_for_incident(member)
            alert = str(labels.get("alertname") or "").lower()
            if any(tok in alert for tok in ("router", "wan", "core", "gateway", "dns")):
                root_id = mid
                break
        cross_fp = len({str(r.get("fingerprint") or r.get("id")) for r in open_rows if str(r.get("id")) in set(member_ids)}) > 1
        clusters.append(
            {
                "fingerprint": fp,
                "root_incident_id": root_id,
                "member_ids": member_ids,
                "member_count": len(member_ids),
                "classification": "root" if len(member_ids) <= 1 else "correlated_symptoms",
                "cross_fingerprint": cross_fp,
                "source": "incident_correlation" if engine_used else "fingerprint_fallback",
            }
        )

    clusters = _collapse_overlapping_clusters(clusters)
    return {
        "ok": True,
        "clusters": clusters,
        "engine": "incident_correlation" if engine_used else "fingerprint_fallback",
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "parallel_correlator": False,
        "advisory_only": True,
        "request_local_engine": engine_used,
        "entrypoint": CORRELATION_API_ENTRYPOINT,
        # Audit R2 B: single owner for open-incident clustering; legacy episode
        # heuristics remain read-only helpers and must not be called from API/UI.
        "correlation_owner": CORRELATION_API_ENTRYPOINT,
        "legacy_episode_index": "read_only_helper",
        "unified": True,
    }
