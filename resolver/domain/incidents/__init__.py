"""Phase 9 incident domain package — typed views over the single correlator owner."""
from __future__ import annotations

from resolver.domain.contracts.catalog import IncidentRecord, RCAResult
from resolver.domain.contracts.incident_ops import (
    CORRELATION_OWNER,
    INCIDENT_OPS_SCHEMA_VERSION,
    CausalRCARead,
    CorrelationClusterView,
    GrafanaIncidentHonesty,
    IncidentOpsFailure,
)
from resolver.domain.incidents.correlation import clusters_from_facade
from resolver.domain.incidents.grafana_honesty import grafana_honesty_from_probe
from resolver.domain.incidents.rca import causal_reads_from_assessment

__all__ = [
    "CORRELATION_OWNER",
    "INCIDENT_OPS_SCHEMA_VERSION",
    "CausalRCARead",
    "CorrelationClusterView",
    "GrafanaIncidentHonesty",
    "IncidentOpsFailure",
    "IncidentRecord",
    "RCAResult",
    "causal_reads_from_assessment",
    "clusters_from_facade",
    "grafana_honesty_from_probe",
]
