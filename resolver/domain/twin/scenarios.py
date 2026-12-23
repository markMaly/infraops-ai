"""Sandbox-only twin cascade scenarios — never authorize physical writes.

Scenarios: loss of path (WAN), DNS peer loss, power/compute loss.
Outputs are advisory evidence for Mode 2/1 gates — never bypass admission.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Mapping, Sequence

from resolver.domain.contracts.twin import TwinConfidence
from resolver.domain.twin.blast_radius import compute_blast_radius, incident_impact
from resolver.domain.twin.graph import TwinDependencyGraph
from resolver.domain.twin.rca import dependency_aware_rca
from resolver.domain.twin.registry import UnifiedAssetRegistry

ScenarioKind = Literal["loss_of_path", "dns_loss", "power_loss", "switch_loss"]


@dataclass(frozen=True)
class ScenarioSpec:
    kind: ScenarioKind
    target_adapter_ids: tuple[str, ...]
    description: str


SCENARIO_CATALOG: tuple[ScenarioSpec, ...] = (
    ScenarioSpec(
        kind="loss_of_path",
        target_adapter_ids=("starlink", "teltonika_5g"),
        description="Primary/secondary WAN path loss cascade",
    ),
    ScenarioSpec(
        kind="dns_loss",
        target_adapter_ids=("technitium_dns",),
        description="Technitium DNS peer/service loss",
    ),
    ScenarioSpec(
        kind="power_loss",
        target_adapter_ids=("ubuntu_nuc", "qnap_ts673a"),
        description="Compute/storage power or host loss",
    ),
    ScenarioSpec(
        kind="switch_loss",
        target_adapter_ids=("mikrotik_crs328", "mikrotik_crs310"),
        description="Access/core switch loss",
    ),
)


def resolve_scenario_targets(
    registry: UnifiedAssetRegistry, spec: ScenarioSpec
) -> tuple[str, ...]:
    ids: list[str] = []
    for adapter_id in spec.target_adapter_ids:
        state = registry.get_by_adapter(adapter_id) or registry.get_by_name(adapter_id)
        if state is not None:
            ids.append(state.asset.id)
    return tuple(ids)


def run_scenario(
    graph: TwinDependencyGraph,
    registry: UnifiedAssetRegistry,
    *,
    kind: ScenarioKind,
    critical_names: Sequence[str] | None = None,
    scope: str = "connectivity",
) -> Mapping[str, object]:
    """Execute one sandbox scenario. Always simulation_only / physical_writes=false."""
    spec = next((s for s in SCENARIO_CATALOG if s.kind == kind), None)
    if spec is None:
        raise ValueError("unknown_scenario_kind")

    origins = resolve_scenario_targets(registry, spec)
    incident_id = f"twin-scenario-{kind}"

    if not origins:
        return {
            "ok": True,
            "kind": kind,
            "description": spec.description,
            "origins": [],
            "impact": {
                "incident_id": incident_id,
                "origin_asset_ids": [],
                "impacted_asset_ids": [],
                "confidence": "unknown",
            },
            "blast": {
                "risk": "unknown",
                "affected": [],
                "simulation_only": True,
                "physical_writes": False,
                "authority": "none",
            },
            "rca": {"hypotheses": []},
            "events_emitted": [],
            "simulation_only": True,
            "physical_writes": False,
            "authority": "none",
            "admission_auto_granted": False,
            "execution_authorization": False,
            "evidence_class": "synthetic",
        }

    impact = incident_impact(
        graph,
        registry,
        incident_id=incident_id,
        origin_asset_ids=origins,
        scope=scope,
        critical_names=critical_names,
    )
    # Mark origins unhealthy for RCA ranking (in-memory only).
    unhealthy = set(origins)
    for asset_id in origins:
        state = registry.get(asset_id)
        if state is None:
            continue
        registry.upsert_asset(
            type(state)(
                asset=state.asset,
                adapter_id=state.adapter_id,
                health="unhealthy",
                confidence="inferred",
                last_observed_at=state.last_observed_at,
                plane_roles=state.plane_roles,
                config_fingerprint=state.config_fingerprint,
                drift_detected=state.drift_detected,
                attributes={**dict(state.attributes), "scenario": kind},
            )
        )

    # Symptoms = impacted leaves beyond origins when available.
    symptoms = list(impact.impacted_asset_ids) or list(origins)
    hyps = dependency_aware_rca(
        graph,
        registry,
        incident_id=incident_id,
        symptom_asset_ids=symptoms,
        unhealthy_asset_ids=unhealthy,
    )

    events = []
    for origin in origins:
        blast = compute_blast_radius(
            graph,
            registry,
            target_asset_id=origin,
            scope=scope,
            critical_names=critical_names,
        )
        events.append(
            {
                "type": f"twin.scenario.{kind}",
                "source": "digital_twin_scenario",
                "subject": origin,
                "evidence_class": "synthetic",
                "authority": "none",
                "payload": {
                    "scenario": kind,
                    "risk": blast.risk,
                    "affected": list(blast.affected_asset_ids),
                    "simulation_only": True,
                    "physical_writes": False,
                },
            }
        )

    conf: TwinConfidence = impact.confidence
    return {
        "ok": True,
        "kind": kind,
        "description": spec.description,
        "origins": list(origins),
        "impact": {
            "incident_id": impact.incident_id,
            "origin_asset_ids": list(impact.origin_asset_ids),
            "impacted_asset_ids": list(impact.impacted_asset_ids),
            "confidence": conf,
        },
        "blast": {
            "target": impact.blast.target_asset_id,
            "risk": impact.blast.risk,
            "affected": list(impact.blast.affected_asset_ids),
            "critical_affected": list(impact.blast.critical_affected),
            "cascading_depth": impact.blast.cascading_depth,
            "confidence": impact.blast.confidence,
            "simulation_only": True,
            "physical_writes": False,
            "authority": "none",
        },
        "rca": {
            "hypotheses": [
                {
                    "id": h.id,
                    "root_asset_id": h.root_asset_id,
                    "hypothesis": h.hypothesis,
                    "confidence": h.confidence,
                    "authority": "none",
                }
                for h in hyps
            ]
        },
        "events_emitted": events,
        "simulation_only": True,
        "physical_writes": False,
        "authority": "none",
        "admission_auto_granted": False,
        "execution_authorization": False,
        "evidence_class": "synthetic",
    }


def run_all_scenarios(
    graph: TwinDependencyGraph,
    registry: UnifiedAssetRegistry,
    *,
    critical_names: Sequence[str] | None = None,
) -> Mapping[str, object]:
    results = [dict(run_scenario(graph, registry, kind=s.kind, critical_names=critical_names)) for s in SCENARIO_CATALOG]
    return {
        "ok": all(r.get("ok") for r in results),
        "scenarios": results,
        "count": len(results),
        "simulation_only": True,
        "physical_writes": False,
        "authority": "none",
        "admission_auto_granted": False,
        "execution_authorization": False,
        "evidence_class": "synthetic",
    }
