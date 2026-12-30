"""Workstream G — Twin + Memory retrieval adapters for Hybrid AI grounding.

Uses real Phase 3/4 modules when present (importlib / DI). Falls back to
mainline ``retrieve_incident_knowledge`` for memory. Honest ``unavailable``
when evidence is missing — never fabricates blast radius or confidence.
"""
from __future__ import annotations

import importlib
import time
from dataclasses import asdict
from typing import Any, Callable, Mapping, Sequence


def _unavailable(*, reason: str, subject: str | None = None, **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": False,
        "available": False,
        "status": "unavailable",
        "reason": reason,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "secret_free": True,
    }
    if subject is not None:
        payload["subject"] = subject
    payload.update(extra)
    return payload


def _record_to_dict(record: Any) -> dict[str, Any]:
    if hasattr(record, "__dataclass_fields__"):
        raw = asdict(record)
    elif isinstance(record, Mapping):
        raw = dict(record)
    else:
        return {"repr": type(record).__name__}
    # Never surface secret-shaped keys.
    return {
        k: v
        for k, v in raw.items()
        if not any(s in str(k).lower() for s in ("password", "token", "secret", "api_key", "bearer"))
    }


class HybridGroundingAdapter:
    """Evidence-based Twin + Memory retrieve for Security Center / Hybrid AI."""

    def __init__(
        self,
        *,
        memory_store: Any | None = None,
        memory_database: str | None = None,
        twin_graph: Any | None = None,
        twin_registry: Any | None = None,
        twin_blast_fn: Callable[..., Any] | None = None,
        incident_knowledge_fn: Callable[..., Sequence[Mapping[str, Any]]] | None = None,
    ) -> None:
        self._memory_store = memory_store
        self._memory_database = memory_database
        self._twin_graph = twin_graph
        self._twin_registry = twin_registry
        self._twin_blast_fn = twin_blast_fn
        self._incident_knowledge_fn = incident_knowledge_fn

    def stubs(self, *, now: float | None = None) -> Sequence[Any]:
        from resolver.domain.contracts.security_center import DependencyContractStub

        stamp = time.time() if now is None else float(now)
        mem = self.memory_retrieve(query={"probe": True})
        twin = self.twin_grounding(subject="probe")
        def _readiness(payload: Mapping[str, Any]) -> str:
            if not payload.get("available"):
                return "unavailable"
            status = str(payload.get("status") or "")
            if status in ("ready", "observed"):
                return "ready"
            if status == "partial":
                return "partial"
            return "partial"

        return (
            DependencyContractStub(
                name="phase2_policy_enforce_consume",
                readiness="partial",
                reason="evaluate_and_enforce present; Phase 2 Final PASS still required for accept.",
                phase="2",
                observed_at=stamp,
            ),
            DependencyContractStub(
                name="phase4_memory_secret_free_retrieve",
                readiness=_readiness(mem),  # type: ignore[arg-type]
                reason=str(mem.get("reason") or "memory_unavailable"),
                phase="4",
                observed_at=stamp,
            ),
            DependencyContractStub(
                name="phase3_twin_blast_radius_grounding",
                readiness=_readiness(twin),  # type: ignore[arg-type]
                reason=str(twin.get("reason") or "twin_unavailable"),
                phase="3",
                observed_at=stamp,
            ),
            DependencyContractStub(
                name="single_eda_bus",
                readiness="partial",
                reason="Reuse sole SQLite EDA bus — no competing security event bus.",
                phase="2",
                observed_at=stamp,
            ),
        )

    def _resolve_memory_store(self) -> Any | None:
        if self._memory_store is not None:
            return self._memory_store
        if not self._memory_database:
            return None
        try:
            mod = importlib.import_module("resolver.infrastructure.persistence.memory_store")
            store_cls = getattr(mod, "SqliteMemoryStore", None)
            if store_cls is None:
                return None
            store = store_cls(self._memory_database)
            if hasattr(store, "ensure_schema"):
                store.ensure_schema()
            return store
        except Exception:
            return None

    def memory_retrieve(self, *, query: Mapping[str, Any]) -> Mapping[str, Any]:
        """Retrieve secret-free incident/correlation memory evidence."""
        if not isinstance(query, Mapping):
            return _unavailable(reason="query_invalid", records=())

        store = self._resolve_memory_store()
        records: list[dict[str, Any]] = []
        source = "none"

        incident_id = str(query.get("incident_id") or "").strip()
        fingerprint = str(query.get("fingerprint") or "").strip()
        correlation_key = str(query.get("correlation_key") or query.get("key") or "").strip()

        if store is not None:
            source = "jarvis_memory_store"
            try:
                if incident_id and hasattr(store, "get_incident"):
                    row = store.get_incident(incident_id)
                    if row is not None:
                        records.append(_record_to_dict(row))
                if fingerprint and hasattr(store, "list_by_fingerprint"):
                    for row in store.list_by_fingerprint(fingerprint, limit=int(query.get("limit") or 20)):
                        records.append(_record_to_dict(row))
                if correlation_key and hasattr(store, "list_correlations"):
                    for row in store.list_correlations(correlation_key, limit=int(query.get("limit") or 50)):
                        records.append(_record_to_dict(row))
            except Exception as exc:
                return _unavailable(reason=f"memory_store_error:{type(exc).__name__}", records=())

        # Mainline incident knowledge (always available on tip) — real retrieve path.
        if not records:
            kn_fn = self._incident_knowledge_fn
            if kn_fn is None:
                try:
                    from resolver.hybrid_ai_engine import retrieve_incident_knowledge as kn_fn
                except Exception:
                    kn_fn = None
            database = self._memory_database or query.get("database")
            labels = query.get("labels") if isinstance(query.get("labels"), Mapping) else {}
            if kn_fn is not None and database and (labels or fingerprint):
                try:
                    related = list(
                        kn_fn(
                            str(database),
                            dict(labels),
                            fingerprint or None,
                            limit=int(query.get("limit") or 5),
                        )
                    )
                    records = [_record_to_dict(r) for r in related]
                    source = "hybrid_incident_knowledge"
                except Exception as exc:
                    return _unavailable(reason=f"incident_knowledge_error:{type(exc).__name__}", records=())

        if query.get("probe") is True:
            if store is not None:
                return {
                    "ok": True,
                    "available": True,
                    "status": "ready",
                    "reason": "memory_store_bound",
                    "authority": "none",
                    "invented_data": False,
                    "secret_free": True,
                    "physical_writes": False,
                    "records": (),
                    "source": "jarvis_memory_store",
                }
            # Mainline Hybrid incident knowledge is a real retrieve substrate on tip.
            try:
                importlib.import_module("resolver.hybrid_ai_engine")
                return {
                    "ok": True,
                    "available": True,
                    "status": "partial",
                    "reason": "incident_knowledge_bound",
                    "authority": "none",
                    "invented_data": False,
                    "secret_free": True,
                    "physical_writes": False,
                    "records": (),
                    "source": "hybrid_incident_knowledge",
                }
            except Exception:
                return _unavailable(
                    reason="memory_store_unbound",
                    records=(),
                    source=source,
                    binding="optional",
                )

        if not records:
            return _unavailable(
                reason="memory_no_matching_evidence",
                records=(),
                source=source,
            )

        return {
            "ok": True,
            "available": True,
            "status": "observed" if records else "unavailable",
            "reason": "memory_retrieve_ok" if records else "memory_empty",
            "authority": "none",
            "invented_data": False,
            "secret_free": True,
            "physical_writes": False,
            "records": tuple(records),
            "source": source,
            "count": len(records),
        }

    def _resolve_twin_blast(self) -> Callable[..., Any] | None:
        if self._twin_blast_fn is not None:
            return self._twin_blast_fn
        try:
            mod = importlib.import_module("resolver.domain.twin.blast_radius")
            fn = getattr(mod, "compute_blast_radius", None)
            return fn if callable(fn) else None
        except Exception:
            return None

    def twin_grounding(self, *, subject: str, target_asset_id: str | None = None) -> Mapping[str, Any]:
        """Ground Hybrid answers on twin blast-radius — advisory only."""
        subject_text = str(subject or "").strip() or "blast_radius"
        target = str(target_asset_id or subject_text).strip()
        if subject_text == "probe" and self._twin_graph is None and self._twin_blast_fn is None:
            # Binding probe without injected twin → try import.
            blast_fn = self._resolve_twin_blast()
            if blast_fn is None:
                return _unavailable(
                    reason="twin_module_unbound",
                    subject=subject_text,
                    blast_radius=None,
                    binding="optional",
                )
            return {
                "ok": True,
                "available": True,
                "status": "ready",
                "subject": subject_text,
                "reason": "twin_blast_module_bound",
                "authority": "none",
                "invented_data": False,
                "physical_writes": False,
                "blast_radius": None,
            }

        blast_fn = self._resolve_twin_blast()
        graph = self._twin_graph
        registry = self._twin_registry

        if blast_fn is None:
            return _unavailable(
                reason="twin_blast_unavailable",
                subject=subject_text,
                blast_radius=None,
            )
        if graph is None or registry is None:
            # Module present but no live graph evidence for this call.
            return _unavailable(
                reason="twin_graph_evidence_missing",
                subject=subject_text,
                blast_radius=None,
                target=target,
            )

        try:
            result = blast_fn(
                graph,
                registry,
                target_asset_id=target,
                scope="service",
            )
        except Exception as exc:
            return _unavailable(
                reason=f"twin_blast_error:{type(exc).__name__}",
                subject=subject_text,
                blast_radius=None,
            )

        try:
            ser_mod = importlib.import_module("resolver.domain.twin.blast_radius")
            serialize = getattr(ser_mod, "serialize_blast", None)
            blast_payload = serialize(result) if callable(serialize) else _record_to_dict(result)
        except Exception:
            blast_payload = _record_to_dict(result)

        return {
            "ok": True,
            "available": True,
            "status": "observed",
            "subject": subject_text,
            "target": target,
            "reason": "twin_blast_grounded",
            "authority": "none",
            "invented_data": False,
            "physical_writes": False,
            "blast_radius": blast_payload,
            "simulation_only": True,
        }
