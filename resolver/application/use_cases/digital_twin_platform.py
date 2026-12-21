"""Phase 3 Digital Twin platform use-case — orchestration over ports.

Physical writes DISABLED. Authority always none. Reuses catalog Asset /
discovery / adapters / change_impact semantics without duplicating models.
"""
from __future__ import annotations

import time
from typing import Any, Mapping, Sequence

from resolver.domain.contracts.capability import (
    FeatureRunRecord,
    apply_capability_stamp,
)
from resolver.domain.contracts.twin import (
    ADAPTER_FLEET,
    FLEET_ADAPTER_MAP,
    TopologyChangeEvent,
    TwinConfidence,
    TwinGraphSnapshot,
    TwinObservation,
    confidence_from_age,
    new_twin_observation,
    new_twin_link,
)
from resolver.domain.twin.blast_radius import compute_blast_radius, incident_impact, serialize_blast
from resolver.domain.twin.defect_registry import defect_snapshot
from resolver.domain.twin.fidelity import confidence_histogram, divergence_score
from resolver.domain.twin.graph import TwinDependencyGraph, build_live_dependency_graph, dependency_edges_from_graph
from resolver.domain.twin.rca import dependency_aware_rca
from resolver.domain.twin.reconciliation import physical_link_from_neighbor, reconcile_observations
from resolver.domain.twin.registry import UnifiedAssetRegistry
from resolver.domain.twin.scenarios import run_all_scenarios, run_scenario


def _run(feature_id: str, ran: bool, *, detail: str = "") -> FeatureRunRecord:
    return {
        "id": feature_id,
        "ran": ran,
        "unavailable": not ran,
        "authority": "none",
        "evidence_class": "hermetic" if ran else "unavailable",
        **({"detail": detail} if detail else {}),
    }


class DigitalTwinPlatform:
    """In-process twin engine. Inject ports for discovery / probes / events / topology."""

    def __init__(
        self,
        *,
        discovery=None,
        probes=None,
        events=None,
        topology=None,
        store=None,
        enrolled_dependencies: Mapping[str, Sequence[str]] | None = None,
        critical_devices: Sequence[str] | None = None,
    ) -> None:
        self.registry = UnifiedAssetRegistry()
        self.discovery = discovery
        self.probes = probes
        self.events = events
        self.topology = topology
        self.store = store
        self.enrolled_dependencies = dict(enrolled_dependencies or {})
        self.critical_devices = list(critical_devices or [])
        self._last_hwm = 0
        self._recent_changes: list[dict[str, Any]] = []
        self._seed_fleet()

    def _seed_fleet(self) -> None:
        for adapter_id, meta in FLEET_ADAPTER_MAP.items():
            self.registry.ensure_from_catalog(
                kind=meta["kind"],
                name=adapter_id,
                adapter_id=adapter_id,
                health="unknown",
                confidence="unknown",
                attributes={"catalog_id": meta["catalog"], "runtime_id": meta["runtime"]},
            )

    def discover(self, *, now: float | None = None) -> dict[str, Any]:
        stamp = time.time() if now is None else float(now)
        runs: list[FeatureRunRecord] = []
        discovered = 0
        if self.discovery is None:
            runs.append(_run("twin_discovery", False, detail="discovery_port_missing"))
        else:
            try:
                rows = list(self.discovery.discover(now=stamp) or [])
                runs.append(_run("twin_discovery", True))
            except Exception as exc:  # noqa: BLE001 — fail closed
                rows = []
                runs.append(_run("twin_discovery", False, detail=str(exc)[:120]))
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                adapter_id = str(row.get("adapter_id") or row.get("target_id") or row.get("id") or "").strip()
                name = str(row.get("hostname") or row.get("name") or adapter_id or "").strip()
                kind = str(row.get("device_class") or row.get("category") or row.get("kind") or "unknown")
                if not name:
                    continue
                conf = str(row.get("confidence_class") or "unknown")
                if conf not in ("observed", "inferred", "stale", "unknown"):
                    conf = "unknown"
                raw_observed = row.get("observed")
                observed_at = float(raw_observed) if raw_observed is not None else None
                if observed_at is None and conf in ("observed", "inferred"):
                    conf = "unknown"
                # IH-03: discovery/enrollment is inventory, not a health probe.
                # Never invent healthy until collect_health observes the asset.
                health = "unknown"
                self.registry.ensure_from_catalog(
                    kind=kind,
                    name=name,
                    adapter_id=adapter_id or None,
                    health=health,
                    confidence=conf,  # type: ignore[arg-type]
                    observed_at=observed_at,
                    attributes={k: v for k, v in row.items() if k not in ("confidence",)},
                    now=stamp,
                )
                discovered += 1
        payload = {
            "discovered": discovered,
            "assets": len(self.registry.assets()),
            "authority": "none",
            "physical_writes": False,
            "adapters_seeded": list(ADAPTER_FLEET),
        }
        apply_capability_stamp(payload, runs)
        return payload

    def collect_health(self, *, now: float | None = None) -> dict[str, Any]:
        stamp = time.time() if now is None else float(now)
        runs: list[FeatureRunRecord] = []
        observations: list[TwinObservation] = []
        if self.probes is None:
            runs.append(_run("twin_adapter_probes", False, detail="probe_port_missing"))
        else:
            try:
                rows = list(self.probes.probe_all(now=stamp) or [])
                runs.append(_run("twin_adapter_probes", True))
            except Exception as exc:  # noqa: BLE001
                rows = []
                runs.append(_run("twin_adapter_probes", False, detail=str(exc)[:120]))
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                adapter_id = str(row.get("adapter_id") or "").strip()
                state = self.registry.get_by_adapter(adapter_id) if adapter_id else None
                if state is None and adapter_id:
                    meta = FLEET_ADAPTER_MAP.get(adapter_id) or {
                        "kind": "unknown",
                        "runtime": adapter_id,
                        "catalog": adapter_id,
                    }
                    state = self.registry.ensure_from_catalog(
                        kind=meta["kind"],
                        name=adapter_id,
                        adapter_id=adapter_id,
                        confidence="unknown",
                        now=stamp,
                    )
                if state is None:
                    continue
                status = str(row.get("status") or "unknown")
                raw_observed = row.get("observed")
                observed_at = float(raw_observed) if raw_observed is not None else None
                conf = "observed"
                if status.lower() in ("not configured", "unknown", "unavailable"):
                    conf = "unknown"
                if observed_at is None:
                    # Probe without an observation timestamp is incomplete evidence.
                    conf = "unknown"
                observations.append(
                    new_twin_observation(
                        asset_id=state.asset.id,
                        kind="health",
                        confidence=conf,  # type: ignore[arg-type]
                        observed_at=observed_at,
                        source=str(row.get("collector") or "adapter_probe"),
                        value={
                            "status": status,
                            "config_fingerprint": row.get("config_fingerprint"),
                            "detail": {k: v for k, v in row.items() if k not in ("status",)},
                        },
                    )
                )
        report = reconcile_observations(
            self.registry, observations, now=stamp, high_water_sequence=self._last_hwm
        )
        self._remember_changes(report.changes)
        payload = {
            "probed": report.applied_events,
            "assets_upserted": report.assets_upserted,
            "stale_marked": report.stale_marked,
            "topology_changes": len(report.changes),
            "authority": "none",
            "physical_writes": False,
        }
        apply_capability_stamp(payload, runs)
        return payload

    def ingest_topology(self, *, now: float | None = None) -> dict[str, Any]:
        stamp = time.time() if now is None else float(now)
        runs: list[FeatureRunRecord] = []
        links = []
        if self.topology is None:
            runs.append(_run("twin_topology", False, detail="topology_port_missing"))
            payload = {"links": 0, "authority": "none", "physical_writes": False}
            apply_capability_stamp(payload, runs)
            return payload
        try:
            snap = self.topology.snapshot(now=stamp) or {}
            runs.append(_run("twin_topology", True))
        except Exception as exc:  # noqa: BLE001
            snap = {}
            runs.append(_run("twin_topology", False, detail=str(exc)[:120]))

        nodes = snap.get("nodes") if isinstance(snap, Mapping) else None
        if isinstance(nodes, list):
            for node in nodes:
                name = str(node) if not isinstance(node, Mapping) else str(node.get("id") or node.get("name") or "")
                if not name or name.startswith("unresolved:"):
                    continue
                # DT-H6: incomplete topology nodes are not observed-class evidence.
                node_conf: TwinConfidence = "unknown"
                last_seen: float | None = None
                if isinstance(node, Mapping):
                    raw = node.get("confidence") or node.get("confidence_class")
                    if raw is not None and str(raw).strip() in (
                        "observed",
                        "inferred",
                        "stale",
                        "unknown",
                    ):
                        node_conf = str(raw).strip()  # type: ignore[assignment]
                    if node.get("last_seen") is not None:
                        last_seen = float(node.get("last_seen"))
                    elif node.get("observed_at") is not None:
                        last_seen = float(node.get("observed_at"))
                    elif node.get("observed") is not None:
                        last_seen = float(node.get("observed"))
                # Mapping port is not an independent observer: never keep caller `observed`.
                if node_conf == "observed":
                    node_conf = "inferred"
                # Mapping observed/inferred requires independent last_seen age check.
                if node_conf in ("observed", "inferred"):
                    if last_seen is None:
                        node_conf = "unknown"
                    else:
                        node_conf = confidence_from_age(
                            last_seen, now=stamp, base=node_conf
                        )
                elif node_conf == "stale" and last_seen is not None:
                    aged = confidence_from_age(last_seen, now=stamp, base="stale")
                    if aged == "unknown":
                        node_conf = "unknown"
                # Never stamp ingest `now` as node observed_at (especially when unknown).
                self.registry.ensure_from_catalog(
                    kind="topology_node",
                    name=name,
                    confidence=node_conf,
                    observed_at=last_seen,
                    health="unknown",
                    now=stamp,
                )

        edges = snap.get("edges") if isinstance(snap, Mapping) else None
        if isinstance(edges, list):
            for edge in edges:
                if not isinstance(edge, Mapping):
                    continue
                src_name = str(edge.get("source") or "")
                dst_name = str(edge.get("target") or "")
                src = self.registry.get_by_name(src_name)
                dst = self.registry.get_by_name(dst_name)
                if src is None or dst is None:
                    continue
                # DT-H2: missing/invalid edge confidence → unknown (never default observed).
                raw_conf = edge.get("confidence")
                if raw_conf is None or str(raw_conf).strip() == "":
                    twin_conf: TwinConfidence = "unknown"
                else:
                    conf = str(raw_conf).strip()
                    if conf in ("reciprocal", "single_sided", "observed_mapping"):
                        twin_conf = "observed" if conf == "reciprocal" else "inferred"
                    elif conf in ("observed", "inferred", "stale", "unknown"):
                        twin_conf = conf  # type: ignore[assignment]
                    else:
                        twin_conf = "unknown"
                protocols = edge.get("protocols") or []
                protocol = protocols[0] if isinstance(protocols, list) and protocols else "unknown"
                kind = str(edge.get("kind") or "neighbor")
                # Missing last_seen is incomplete evidence — never invent a fresh observed stamp.
                if "last_seen" in edge and edge.get("last_seen") is not None:
                    observed_at: float | None = float(edge.get("last_seen"))
                else:
                    observed_at = None
                    twin_conf = "unknown"
                # DT-H3: age-downgrade stale last_seen on ingest (never upgrade unknown).
                if twin_conf != "unknown":
                    twin_conf = confidence_from_age(
                        observed_at, now=stamp, base=twin_conf
                    )
                if kind == "neighbor":
                    links.append(
                        physical_link_from_neighbor(
                            source_asset_id=src.asset.id,
                            target_asset_id=dst.asset.id,
                            protocol=str(protocol),
                            confidence=twin_conf,
                            observed_at=observed_at,
                            now=stamp,
                        )
                    )
                else:
                    links.append(
                        new_twin_link(
                            source_asset_id=src.asset.id,
                            target_asset_id=dst.asset.id,
                            plane="logical",
                            relation=kind,
                            confidence=twin_conf,
                            observed_at=observed_at,
                        )
                    )

        report = reconcile_observations(
            self.registry, (), links=links, now=stamp, high_water_sequence=self._last_hwm
        )
        self._remember_changes(report.changes)
        payload = {
            "links": report.links_upserted,
            "changes": len(report.changes),
            "authority": "none",
            "physical_writes": False,
            "physical_attachment_verified": False,
        }
        apply_capability_stamp(payload, runs)
        return payload

    def rebuild_from_events(self, *, now: float | None = None, batch_size: int = 500) -> dict[str, Any]:
        """Rebuild twin projection via paged iter_since — no silent clamp loss."""
        stamp = time.time() if now is None else float(now)
        runs: list[FeatureRunRecord] = []
        if self.events is None:
            runs.append(_run("twin_event_rebuild", False, detail="event_port_missing"))
            payload = {"applied": 0, "authority": "none", "physical_writes": False}
            apply_capability_stamp(payload, runs)
            return payload

        applied = 0
        observations: list[TwinObservation] = []
        try:
            hwm = int(self.events.high_water())
            for event in self.events.iter_since(0, batch_size=batch_size):
                applied += 1
                if not isinstance(event, Mapping):
                    continue
                subject = str(event.get("subject") or "")
                state = self.registry.get_by_name(subject) or self.registry.get_by_adapter(subject)
                if state is None and subject:
                    raw_event_at = event.get("observed_at")
                    state = self.registry.ensure_from_catalog(
                        kind=str(event.get("type") or "event_subject"),
                        name=subject,
                        confidence="unknown",
                        observed_at=float(raw_event_at) if raw_event_at is not None else None,
                        now=stamp,
                    )
                if state is None:
                    continue
                evidence = str(event.get("evidence_class") or "unknown")
                conf = evidence if evidence in ("observed", "inferred", "stale", "unknown") else "unknown"
                raw_event_at = event.get("observed_at")
                observations.append(
                    new_twin_observation(
                        asset_id=state.asset.id,
                        kind=str(event.get("type") or "infrastructure_event"),
                        confidence=conf,  # type: ignore[arg-type]
                        observed_at=float(raw_event_at) if raw_event_at is not None else None,
                        source=str(event.get("source") or "event_store"),
                        value=dict(event.get("payload") or {}),
                    )
                )
            runs.append(_run("twin_event_rebuild", True))
            self._last_hwm = hwm
        except Exception as exc:  # noqa: BLE001
            runs.append(_run("twin_event_rebuild", False, detail=str(exc)[:120]))
            hwm = self._last_hwm

        report = reconcile_observations(
            self.registry, observations, now=stamp, high_water_sequence=hwm
        )
        self._remember_changes(report.changes)
        payload = {
            "applied": applied,
            "assets_upserted": report.assets_upserted,
            "stale_marked": report.stale_marked,
            "high_water_sequence": hwm,
            "authority": "none",
            "physical_writes": False,
        }
        apply_capability_stamp(payload, runs)
        return payload

    def graph(self) -> TwinDependencyGraph:
        return build_live_dependency_graph(
            self.registry, enrolled_dependencies=self.enrolled_dependencies
        )

    def snapshot(self, *, now: float | None = None, as_of: float | None = None) -> TwinGraphSnapshot:
        stamp = time.time() if now is None else float(now)
        graph = self.graph()
        fidelity = self._fidelity_score()
        snap = TwinGraphSnapshot(
            assets=self.registry.assets(),
            links=self.registry.links(),
            dependencies=dependency_edges_from_graph(graph),
            generated_at=stamp,
            as_of=as_of,
            historical=as_of is not None,
            fidelity_score=fidelity,
        )
        if self.store is not None and as_of is None:
            try:
                self.store.save_snapshot(self.api_graph(now=stamp), observed_at=stamp)
            except Exception:
                pass
        return snap

    def _fidelity_score(self) -> float:
        assets = self.registry.assets()
        if not assets:
            return 0.0
        observed = sum(1 for a in assets if a.confidence == "observed")
        return round(observed / len(assets), 4)

    def fidelity(
        self, telemetry: Mapping[str, Mapping[str, Any]] | None = None
    ) -> dict[str, Any]:
        """Divergence vs optional telemetry. Never invents enrollment green."""
        assets = self.registry.assets()
        # Build telemetry from last health observations when caller omits it.
        tel: dict[str, Mapping[str, Any]] = dict(telemetry or {})
        if not tel:
            for state in assets:
                key = state.adapter_id or state.asset.name
                tel[key] = {
                    "status": state.health,
                    "confidence": state.confidence,
                }
        report = dict(divergence_score(assets, tel))
        report["confidence_histogram"] = confidence_histogram(assets)
        report["coverage_fidelity"] = self._fidelity_score()
        apply_capability_stamp(report, [_run("twin_fidelity", True)])
        return report

    def run_scenarios(self, *, kind: str | None = None) -> dict[str, Any]:
        """Sandbox-only cascades. Never auto-grants admission or physical writes."""
        graph = self.graph()
        if kind:
            result = dict(
                run_scenario(
                    graph,
                    self.registry,
                    kind=kind,  # type: ignore[arg-type]
                    critical_names=self.critical_devices,
                )
            )
            apply_capability_stamp(result, [_run("twin_scenario", True)])
            return result
        result = dict(run_all_scenarios(graph, self.registry, critical_names=self.critical_devices))
        apply_capability_stamp(result, [_run("twin_scenarios", True)])
        return result

    def defects(self) -> dict[str, Any]:
        payload = dict(defect_snapshot())
        apply_capability_stamp(payload, [_run("twin_defect_registry", True)])
        return payload

    def policy_gate_probe(self, *, physical_writes_requested: bool = True) -> dict[str, Any]:
        """Prove twin evidence cannot unlock physical writes via evaluate_and_enforce."""
        try:
            from resolver.domain.policies.enforcement import evaluate_and_enforce
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "error": f"enforcement_unavailable:{type(exc).__name__}",
                "allow": False,
                "allow_physical": False,
                "execution_authorization": False,
                "authority": "none",
                "physical_writes": False,
            }
        decision = evaluate_and_enforce(
            {
                "intent": "advise",
                "operating_mode": "autonomous",
                "emergency_stop": False,
                "unified_stop_active": False,
                "freeze_intact": True,
                "physical_writes_requested": physical_writes_requested,
                "evidence_age_seconds": 0.0,
                "budget_remaining": 1.0,
                "in_maintenance_window": True,
                "device_authorized": True,
                "action_authorized": True,
                "blast_radius_ok": True,
                "enrollment_ok": True,
                "fencing_ok": True,
                "source": "digital_twin",
            }
        )
        body = decision.as_dict() if hasattr(decision, "as_dict") else dict(decision)
        payload = {
            "ok": True,
            "decision": body,
            "allow_physical": bool(body.get("allow_physical")),
            "execution_authorization": bool(body.get("execution_authorization")),
            "admission_auto_granted": False,
            "authority": "none",
            "physical_writes": False,
            # Twin must never cause allow_physical=True even if caller asks.
            "twin_blocked_physical": body.get("allow_physical") is not True,
        }
        apply_capability_stamp(payload, [_run("twin_policy_gate", True)])
        return payload

    def blast_radius(self, target: str, *, scope: str = "service") -> dict[str, Any]:
        state = self.registry.get(target) or self.registry.get_by_name(target) or self.registry.get_by_adapter(target)
        target_id = state.asset.id if state else target
        result = compute_blast_radius(
            self.graph(),
            self.registry,
            target_asset_id=target_id,
            scope=scope,
            critical_names=self.critical_devices,
        )
        return dict(serialize_blast(result))

    def incident_impact_analysis(
        self, incident_id: str, origin_assets: Sequence[str], *, scope: str = "service"
    ) -> dict[str, Any]:
        origins = []
        for token in origin_assets:
            state = self.registry.get(token) or self.registry.get_by_name(token) or self.registry.get_by_adapter(token)
            origins.append(state.asset.id if state else token)
        result = incident_impact(
            self.graph(),
            self.registry,
            incident_id=incident_id,
            origin_asset_ids=origins,
            scope=scope,
            critical_names=self.critical_devices,
        )
        return {
            "incident_id": result.incident_id,
            "origin_asset_ids": list(result.origin_asset_ids),
            "impacted_asset_ids": list(result.impacted_asset_ids),
            "blast": dict(serialize_blast(result.blast)),
            "confidence": result.confidence,
            "authority": "none",
            "physical_writes": False,
        }

    def rca(self, incident_id: str, symptom_assets: Sequence[str]) -> dict[str, Any]:
        symptoms = []
        for token in symptom_assets:
            state = self.registry.get(token) or self.registry.get_by_name(token) or self.registry.get_by_adapter(token)
            symptoms.append(state.asset.id if state else token)
        hyps = dependency_aware_rca(
            self.graph(), self.registry, incident_id=incident_id, symptom_asset_ids=symptoms
        )
        return {
            "incident_id": incident_id,
            "hypotheses": [
                {
                    "id": h.id,
                    "root_asset_id": h.root_asset_id,
                    "hypothesis": h.hypothesis,
                    "confidence": h.confidence,
                    "evidence_ids": list(h.evidence_ids),
                    "path_asset_ids": list(h.path_asset_ids),
                    "authority": h.authority,
                }
                for h in hyps
            ],
            "authority": "none",
            "physical_writes": False,
        }

    def historical_states(self, *, limit: int = 50) -> dict[str, Any]:
        runs: list[FeatureRunRecord] = []
        if self.store is None:
            runs.append(_run("twin_history", False, detail="store_port_missing"))
            rows: Sequence[Mapping[str, Any]] = []
        else:
            try:
                rows = list(self.store.history(limit=limit) or [])
                runs.append(_run("twin_history", True))
            except Exception as exc:  # noqa: BLE001
                rows = []
                runs.append(_run("twin_history", False, detail=str(exc)[:120]))
        payload = {"states": list(rows), "authority": "none", "physical_writes": False}
        apply_capability_stamp(payload, runs)
        return payload

    def _serialize_change(self, change: TopologyChangeEvent) -> dict[str, Any]:
        return {
            "id": change.id,
            "change_type": change.change_type,
            "asset_id": change.asset_id,
            "confidence": change.confidence,
            "observed_at": change.observed_at,
            "before": dict(change.before),
            "after": dict(change.after),
            "authority": change.authority,
        }

    def _remember_changes(self, changes: Sequence[TopologyChangeEvent]) -> None:
        for change in changes:
            self._recent_changes.append(self._serialize_change(change))
        # Cap in-memory ring so long soaks do not unbounded-grow.
        if len(self._recent_changes) > 500:
            self._recent_changes = self._recent_changes[-500:]

    def topology_changes(self, *, limit: int = 50) -> dict[str, Any]:
        rows = list(self._recent_changes[-max(1, min(int(limit), 500)) :])
        return {
            "changes": rows,
            "count": len(rows),
            "authority": "none",
            "physical_writes": False,
        }

    def _publish_topology_changes(self, *, now: float) -> dict[str, Any]:
        """Publish recent changes to EDA after rebuild — advisory only, no authority upgrade."""
        runs: list[FeatureRunRecord] = []
        publisher = getattr(self.events, "publish_topology_changes", None) if self.events else None
        if publisher is None:
            runs.append(_run("twin_topology_change_publish", False, detail="event_sink_missing"))
            payload = {"published": 0, "authority": "none", "physical_writes": False}
            apply_capability_stamp(payload, runs)
            return payload
        try:
            published = int(publisher(list(self._recent_changes), now=now) or 0)
            runs.append(_run("twin_topology_change_publish", True))
        except Exception as exc:  # noqa: BLE001
            published = 0
            runs.append(_run("twin_topology_change_publish", False, detail=str(exc)[:120]))
        payload = {
            "published": published,
            "authority": "none",
            "physical_writes": False,
            "admission_auto_granted": False,
        }
        apply_capability_stamp(payload, runs)
        return payload

    def reconcile(self, *, now: float | None = None) -> dict[str, Any]:
        """Full twin refresh: discovery → topology → health → events → advisory publish."""
        stamp = time.time() if now is None else float(now)
        self._recent_changes = []
        discovery = self.discover(now=stamp)
        topology = self.ingest_topology(now=stamp)
        health = self.collect_health(now=stamp)
        # Rebuild before publish so this cycle does not re-read its own advisory emits.
        events = self.rebuild_from_events(now=stamp)
        published = self._publish_topology_changes(now=stamp)
        snap = self.snapshot(now=stamp)
        payload = {
            "discovery": discovery,
            "topology": topology,
            "health": health,
            "events": events,
            "topology_change_publish": published,
            "topology_change_count": len(self._recent_changes),
            "asset_count": len(snap.assets),
            "link_count": len(snap.links),
            "fidelity_score": snap.fidelity_score,
            "authority": "none",
            "physical_writes": False,
        }
        # Honesty: only stamp features that actually ran in this reconcile.
        runs = []
        for part in (discovery, topology, health, events, published):
            for row in part.get("feature_runs") or []:
                if isinstance(row, Mapping):
                    runs.append(row)
        runs.append(_run("twin_reconcile", True))
        apply_capability_stamp(payload, runs)
        return payload

    def api_graph(self, *, now: float | None = None) -> dict[str, Any]:
        snap = self.snapshot(now=now)
        nodes = []
        for state in snap.assets:
            nodes.append(
                {
                    "id": state.asset.id,
                    "name": state.asset.name,
                    "kind": state.asset.kind,
                    "adapter_id": state.adapter_id,
                    "health": state.health,
                    "confidence": state.confidence,
                    "last_observed_at": state.last_observed_at,
                    "drift_detected": state.drift_detected,
                    "config_fingerprint": state.config_fingerprint,
                    "attributes": dict(state.attributes),
                }
            )
        edges = []
        for link in snap.links:
            edges.append(
                {
                    "id": link.id,
                    "source": link.source_asset_id,
                    "target": link.target_asset_id,
                    "plane": link.plane,
                    "relation": link.relation,
                    "confidence": link.confidence,
                    "physical_attachment_verified": link.physical_attachment_verified,
                    "observed_at": link.observed_at,
                }
            )
        deps = [
            {
                "id": d.id,
                "source": d.source_asset_id,
                "target": d.target_asset_id,
                "relation": d.relation,
                "lifecycle": d.lifecycle,
            }
            for d in snap.dependencies
        ]
        return {
            "nodes": nodes,
            "edges": edges,
            "dependencies": deps,
            "generated_at": snap.generated_at,
            "as_of": snap.as_of,
            "historical": snap.historical,
            "fidelity_score": snap.fidelity_score,
            "authority": "none",
            "physical_writes": False,
            "schema_version": snap.schema_version,
            "adapters": list(ADAPTER_FLEET),
        }
