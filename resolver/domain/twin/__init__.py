"""Digital Twin domain services — pure, no I/O."""
from __future__ import annotations

from .blast_radius import compute_blast_radius, incident_impact
from .defect_registry import TWIN_DEFECT_REGISTRY, defect_snapshot
from .fidelity import confidence_histogram, divergence_score
from .graph import TwinDependencyGraph, build_live_dependency_graph
from .rca import dependency_aware_rca
from .reconciliation import mark_stale_assets, reconcile_observations
from .registry import UnifiedAssetRegistry
from .scenarios import SCENARIO_CATALOG, run_all_scenarios, run_scenario

__all__ = [
    "UnifiedAssetRegistry",
    "TwinDependencyGraph",
    "build_live_dependency_graph",
    "compute_blast_radius",
    "incident_impact",
    "dependency_aware_rca",
    "reconcile_observations",
    "mark_stale_assets",
    "run_scenario",
    "run_all_scenarios",
    "SCENARIO_CATALOG",
    "divergence_score",
    "confidence_histogram",
    "TWIN_DEFECT_REGISTRY",
    "defect_snapshot",
]
