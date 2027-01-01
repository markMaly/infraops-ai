"""Compatibility facade for dependency intelligence. New callers use the layered modules."""
from resolver.application.use_cases.dependency_analysis import dependency_map_view, dependency_refresh
from resolver.domain.dependencies.evaluation import (
    dependency_benchmark,
    dependency_blast_paths,
    dependency_cascade,
    dependency_criticality,
    dependency_group_satisfied,
    dependency_impact,
    dependency_learn_candidate,
    dependency_pre_change,
    dependency_recovery_order,
    dependency_recovery_plan,
    dependency_redundancy,
    dependency_resilience_report,
    dependency_scenario,
    dependency_shared_upstream,
    dependency_simulate_isolated,
    dependency_spof,
    dependency_unified_decision,
    dependency_what_if,
)
from resolver.domain.dependencies.language import dependency_nl_answer, dependency_resolve_assets
from resolver.domain.dependencies.model import canonical_confidence, canonical_relation
from resolver.infrastructure.adapters.dependency_observations import dependency_collect_authorized_sources, dependency_discover
from resolver.infrastructure.persistence.dependency_graph import (
    dependency_correct,
    dependency_graph_load,
    dependency_graph_persist,
    dependency_history_compare,
    dependency_intelligence_ensure_schema,
    dependency_health_project,
    dependency_health_snapshot,
    dependency_learn_from_history,
    dependency_candidate_decide,
    dependency_candidate_list,
)

__all__ = [name for name in globals() if name.startswith("dependency_") or name.startswith("canonical_")]
