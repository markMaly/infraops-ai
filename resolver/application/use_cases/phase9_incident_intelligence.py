"""Phase 9 / Workstream H — incident intelligence (Grafana feed + Jira observe).

Wraps existing ``incident_correlation_facade`` + ``rca_engine``. Does not create
a second correlator or parallel incident DB. Jira integration is observe/probe
only — no create/close/reopen. Optional EDA publish is advisory.
"""
from __future__ import annotations

from typing import Any, Mapping, Protocol, Sequence

from resolver.application.ports.incidents import (
    GrafanaProbePort,
    IncidentEventPublishPort,
    IncidentFeedPort,
)
from resolver.application.use_cases.incident_correlation_facade import (
    CORRELATION_API_ENTRYPOINT,
    correlate_open_incidents,
)
from resolver.domain.contracts.events import (
    project_incident_correlated,
    project_incident_rca_assessed,
)
from resolver.domain.contracts.incident_ops import (
    CausalRCARead,
    CorrelationClusterView,
    GrafanaIncidentHonesty,
)
from resolver.domain.incidents.correlation import clusters_from_facade
from resolver.domain.incidents.grafana_honesty import grafana_honesty_from_probe
from resolver.domain.incidents.rca import causal_reads_from_assessment


class JiraObservePort(Protocol):
    def observe(self, *, now: float | None = None) -> Mapping[str, Any]:
        ...


class Phase9IncidentIntelligence:
    """Incident intelligence — authority=none, no physical writes / Jira mutations."""

    def __init__(
        self,
        feed: IncidentFeedPort,
        grafana: GrafanaProbePort,
        *,
        publisher: IncidentEventPublishPort | None = None,
        jira_observe: JiraObservePort | None = None,
    ) -> None:
        self._feed = feed
        self._grafana = grafana
        self._publisher = publisher
        self._jira = jira_observe
    @property
    def correlation_owner(self) -> str:
        return CORRELATION_API_ENTRYPOINT

    def correlate(self, *, now: float | None = None) -> Sequence[CorrelationClusterView]:
        incidents = list(self._feed.list_open_incidents(now=now))
        raw = correlate_open_incidents(incidents, now=now)
        if raw.get("parallel_correlator") is True:
            raise RuntimeError("parallel_correlator_forbidden")
        clusters = clusters_from_facade(raw)
        if self._publisher is not None:
            for cluster in clusters:
                event = project_incident_correlated(
                    {
                        "cluster_id": cluster.id,
                        "fingerprint": cluster.fingerprint,
                        "root_incident_id": cluster.root_incident_id,
                        "member_ids": list(cluster.member_ids),
                        "classification": cluster.classification,
                        "correlation_owner": CORRELATION_API_ENTRYPOINT,
                    },
                    now=now,
                )
                if event is not None:
                    self._publisher.publish(event)
        return clusters

    def rca_read(
        self,
        incident_id: str,
        context: Mapping[str, Any],
        *,
        drift: Sequence[Mapping[str, Any]] | None = None,
        recurrence: bool | None = None,
        now: float | None = None,
    ) -> Sequence[CausalRCARead]:
        from resolver.rca_engine import rca_assess

        assessment = rca_assess(dict(context), list(drift or ()), recurrence)
        evidence_ids: list[str] = []
        for key in ("evidence_ids", "monitoring_evidence"):
            rows = context.get(key)
            if isinstance(rows, list):
                for row in rows[:16]:
                    if isinstance(row, Mapping) and row.get("id"):
                        evidence_ids.append(str(row["id"]))
                    elif isinstance(row, str):
                        evidence_ids.append(row)
        # Engine evidence_sources become synthetic hermetic ids when context lacks ids.
        reads = causal_reads_from_assessment(
            incident_id,
            assessment,
            evidence_ids=tuple(evidence_ids),
            now=now,
        )
        if self._publisher is not None:
            for read in reads:
                event = project_incident_rca_assessed(
                    {
                        "rca_id": read.id,
                        "incident_id": read.incident_id,
                        "cause": read.cause,
                        "layer": read.layer,
                        "claim_kind": read.claim_kind,
                        "evidence_ids": list(read.evidence_ids),
                        "confirmed": read.confirmed,
                    },
                    now=now,
                )
                if event is not None:
                    self._publisher.publish(event)
        return reads

    def grafana_honesty(self, *, now: float | None = None) -> GrafanaIncidentHonesty:
        probe = self._grafana.probe(now=now)
        count = None
        if probe.get("available") or probe.get("ok") or probe.get("probe_ok"):
            try:
                count = len(list(self._feed.list_open_incidents(now=now)))
            except Exception:
                count = None
        return grafana_honesty_from_probe(probe, incident_count=count, now=now)

    def jira_lifecycle(self, *, now: float | None = None) -> Mapping[str, Any]:
        if self._jira is None:
            return {
                "ok": False,
                "available": False,
                "status": "unavailable",
                "reason": "jira_observe_not_wired",
                "lifecycle_writes": False,
                "authority": "none",
                "physical_writes": False,
                "invented_data": False,
            }
        result = dict(self._jira.observe(now=now))
        # Fail-closed: never claim write capability from this surface.
        result["lifecycle_writes"] = False
        result["create_incident"] = False
        result["close_incident"] = False
        result["reopen_incident"] = False
        result["physical_writes"] = False
        result["authority"] = "none"
        return result

    def snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        clusters = self.correlate(now=now)
        honesty = self.grafana_honesty(now=now)
        jira = self.jira_lifecycle(now=now)
        return {
            "ok": True,
            "correlation_owner": CORRELATION_API_ENTRYPOINT,
            "parallel_correlator": False,
            "clusters": [
                {
                    "id": c.id,
                    "fingerprint": c.fingerprint,
                    "root_incident_id": c.root_incident_id,
                    "member_ids": list(c.member_ids),
                    "classification": c.classification,
                    "source": c.source,
                }
                for c in clusters
            ],
            "grafana": {
                "health": honesty.health,
                "available": honesty.available,
                "incident_count": honesty.incident_count,
                "reason": honesty.reason,
                "healthy_zeros_fabricated": False,
            },
            "jira": {
                "available": bool(jira.get("available")),
                "status": jira.get("status"),
                "reason": jira.get("reason"),
                "lifecycle_writes": False,
            },
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
        }
