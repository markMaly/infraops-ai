"""FR-04 — human-readable incident decision explanations.

Does not create a parallel resolver. Summarizes existing incident / resolver /
root-cause fields into Confirmed / Hypothesis / Unknown claims.
"""
from __future__ import annotations

from typing import Any


def _incident_explanation_claim(text: str, kind: str, source: str | None = None) -> dict[str, Any]:
    if kind not in ("confirmed", "hypothesis", "unknown"):
        raise ValueError("invalid_claim_kind")
    return {"text": text, "kind": kind, "source": source}


def explain_incident(incident: dict[str, Any] | None) -> dict[str, Any]:
    """Explain one incident record for UI / assistant surfaces."""
    if not isinstance(incident, dict):
        return {
            "ok": False,
            "summary": "Incident evidence unavailable.",
            "claims": [_incident_explanation_claim("Incident payload missing.", "unknown", "incident")],
            "authority": "none",
            "invented_data": False,
        }

    claims: list[dict[str, Any]] = []
    labels = {}
    event = incident.get("event")
    if isinstance(event, dict):
        labels = event.get("labels") if isinstance(event.get("labels"), dict) else {}
    elif isinstance(incident.get("labels"), dict):
        labels = incident["labels"]

    alert = labels.get("alertname") or incident.get("summary") or incident.get("id")
    if alert:
        claims.append(_incident_explanation_claim(f"Observed alert: {alert}.", "confirmed", "incident"))
    else:
        claims.append(_incident_explanation_claim("Alert name unavailable.", "unknown", "incident"))

    state = incident.get("state") or incident.get("status")
    if state:
        claims.append(_incident_explanation_claim(f"Incident state: {state}.", "confirmed", "incident"))

    resolver = incident.get("resolver") if isinstance(incident.get("resolver"), dict) else {}
    phase = resolver.get("phase")
    detail = resolver.get("detail")
    if phase:
        claims.append(_incident_explanation_claim(f"JARVIS phase: {phase}.", "confirmed", "resolver"))
    if isinstance(detail, str) and detail.strip():
        claims.append(_incident_explanation_claim(detail.strip(), "hypothesis", "resolver"))

    candidates = incident.get("root_cause_candidates")
    if isinstance(candidates, list) and candidates:
        top = candidates[0]
        if isinstance(top, dict):
            cid = top.get("id") or top.get("candidate") or "candidate"
            score = top.get("score")
            text = f"Leading root-cause candidate: {cid}"
            if type(score) in (int, float):
                text += f" (score {score})"
            text += " — requires independent verification."
            claims.append(_incident_explanation_claim(text, "hypothesis", "root_cause"))
        else:
            claims.append(_incident_explanation_claim("Root-cause candidates present but malformed.", "unknown", "root_cause"))
    elif "root_cause_candidates" in incident:
        claims.append(_incident_explanation_claim("No root-cause candidates recorded.", "unknown", "root_cause"))

    jira = labels.get("jira") or incident.get("jira")
    if jira:
        claims.append(_incident_explanation_claim(f"Linked Jira issue: {jira}.", "confirmed", "jira"))

    recurrence = incident.get("recurrence") if isinstance(incident.get("recurrence"), dict) else None
    if recurrence and type(recurrence.get("occurrences")) is int:
        claims.append(
            _incident_explanation_claim(
                f"Recurrence count: {recurrence['occurrences']} observed episode(s).",
                "confirmed",
                "recurrence",
            )
        )

    correlated = incident.get("correlated_member_ids")
    if isinstance(correlated, list) and len(correlated) > 1:
        claims.append(
            _incident_explanation_claim(
                f"Correlated symptom group size: {len(correlated)} "
                f"(root candidate {incident.get('correlated_root_id') or incident.get('id')}).",
                "hypothesis",
                "incident_correlation",
            )
        )

    # Shared UX-19 / JI-* provenance (read-only; no second incident DB).
    evidence_pack = None
    try:
        build = globals().get("build_incident_evidence_pack")
        if not callable(build):
            import importlib

            build = getattr(
                importlib.import_module("resolver.incident_evidence_pack"),
                "build_incident_evidence_pack",
            )

        evidence_pack = build(incident)
        if isinstance(evidence_pack, dict) and evidence_pack.get("ok"):
            prov = evidence_pack.get("provenance") if isinstance(evidence_pack.get("provenance"), dict) else {}
            channel = prov.get("channel") or "unknown"
            claims.append(
                _incident_explanation_claim(
                    f"Evidence provenance channel: {channel}.",
                    "confirmed" if channel != "unknown" else "unknown",
                    "incident_evidence_pack",
                )
            )
            claims.append(
                _incident_explanation_claim(
                    f"Alert state {evidence_pack.get('alert_state')} · remediation {evidence_pack.get('remediation_state')} (separate).",
                    "confirmed",
                    "incident_evidence_pack",
                )
            )
            if evidence_pack.get("grafana_resolved_is_not_verification"):
                claims.append(
                    _incident_explanation_claim(
                        "Grafana resolve is not independent repair verification.",
                        "confirmed",
                        "incident_evidence_pack",
                    )
                )
    except Exception:
        evidence_pack = None

    confirmed = [c for c in claims if c["kind"] == "confirmed"]
    hypotheses = [c for c in claims if c["kind"] == "hypothesis"]
    unknowns = [c for c in claims if c["kind"] == "unknown"]
    summary_parts = []
    if alert:
        summary_parts.append(str(alert))
    if phase:
        summary_parts.append(f"phase {phase}")
    if state:
        summary_parts.append(f"state {state}")
    return {
        "ok": True,
        "summary": " · ".join(summary_parts) if summary_parts else "Incident explanation",
        "claims": claims,
        "counts": {
            "confirmed": len(confirmed),
            "hypothesis": len(hypotheses),
            "unknown": len(unknowns),
        },
        "evidence_pack": evidence_pack if isinstance(evidence_pack, dict) else None,
        "authority": "none",
        "invented_data": False,
        "requires_independent_verification": True,
        "ji_contract": "ux19_ji_shared_v1",
    }


def explain_incidents(rows: list | None) -> dict[str, Any]:
    """Batch-explain open incidents for briefing surfaces."""
    if rows is None:
        return {
            "ok": False,
            "explanations": [],
            "authority": "none",
            "reason": "incidents_unavailable",
            "invented_data": False,
        }
    if not isinstance(rows, list):
        return {
            "ok": False,
            "explanations": [],
            "authority": "none",
            "reason": "invalid_incidents_payload",
            "invented_data": False,
        }
    # Enrich with correlation clusters from the existing engine (no parallel resolver).
    correlation = None
    try:
        from resolver.application.use_cases.incident_correlation_facade import (
            correlate_open_incidents,
        )

        correlation = correlate_open_incidents(rows)
        by_id: dict[str, dict[str, Any]] = {}
        for cluster in correlation.get("clusters") or []:
            if not isinstance(cluster, dict):
                continue
            for mid in cluster.get("member_ids") or []:
                by_id[str(mid)] = cluster
        enriched = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            copy = dict(row)
            cluster = by_id.get(str(row.get("id") or ""))
            if cluster:
                copy["correlated_member_ids"] = list(cluster.get("member_ids") or [])
                copy["correlated_root_id"] = cluster.get("root_incident_id")
            enriched.append(copy)
        rows = enriched
    except Exception:
        correlation = {
            "ok": False,
            "reason": "correlation_unavailable",
            "clusters": [],
            "authority": "none",
            "invented_data": False,
        }
    explanations = [explain_incident(row) for row in rows if isinstance(row, dict)]
    return {
        "ok": True,
        "explanations": explanations,
        "count": len(explanations),
        "correlation": correlation,
        "authority": "none",
        "invented_data": False,
    }
