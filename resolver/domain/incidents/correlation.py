"""Pure helpers mapping correlator façade output → typed cluster views."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from resolver.domain.contracts.incident_ops import (
    CORRELATION_OWNER,
    CorrelationClusterView,
    new_correlation_cluster_id,
)


def clusters_from_facade(result: Mapping[str, Any] | None) -> tuple[CorrelationClusterView, ...]:
    """Project façade dict into typed views; refuse parallel correlator stamps."""
    if not isinstance(result, Mapping):
        return ()
    if result.get("parallel_correlator") is True:
        raise ValueError("parallel_correlator_forbidden")
    owner = str(result.get("correlation_owner") or result.get("entrypoint") or "")
    if owner and owner != CORRELATION_OWNER:
        raise ValueError("unexpected_correlation_owner")
    clusters = result.get("clusters")
    if not isinstance(clusters, list):
        return ()
    out: list[CorrelationClusterView] = []
    for row in clusters:
        if not isinstance(row, Mapping):
            continue
        members = row.get("member_ids") or ()
        if isinstance(members, Sequence) and not isinstance(members, (str, bytes)):
            member_ids = tuple(str(m) for m in members)
        else:
            member_ids = ()
        root = row.get("root_incident_id")
        out.append(
            CorrelationClusterView(
                id=new_correlation_cluster_id(),
                fingerprint=str(row.get("fingerprint") or "unknown"),
                root_incident_id=str(root) if root is not None else None,
                member_ids=member_ids,
                classification=str(row.get("classification") or "unknown"),
                source=str(row.get("source") or "incident_correlation"),
                cross_fingerprint=bool(row.get("cross_fingerprint")),
            )
        )
    return tuple(out)
