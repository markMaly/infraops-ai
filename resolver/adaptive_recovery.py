"""Compatibility facade for adaptive recovery. New callers use the layered modules."""
from resolver.application.services.recovery_settings import adaptive_recovery_config, adaptive_recovery_mode
from resolver.application.use_cases.adaptive_recovery import (
    adaptive_apply_runtime_decision,
    adaptive_collect_diagnostics,
    adaptive_current_correlations,
    adaptive_dependency_reevaluation,
    adaptive_enforced_hold,
    adaptive_pre_dispatch_guard,
    adaptive_runtime_context_from_case,
)
from resolver.application.use_cases.recovery_runtime_hooks import (
    adaptive_runtime_diagnosis_gate,
    adaptive_runtime_maintenance_tick,
    adaptive_runtime_open_verified_episode,
    adaptive_runtime_record_escalation,
    adaptive_runtime_select_strategy,
)
from resolver.domain.recovery.decisions import (
    adaptive_evidence_freshness,
    adaptive_recovery_decide,
    adaptive_slovak_explanation,
)
from resolver.domain.recovery.identity import (
    adaptive_action_id,
    adaptive_enrollment_digest,
    adaptive_identity_from_case,
    adaptive_legacy_recovery_identity,
    adaptive_recovery_identity,
    adaptive_target_hash,
)
from resolver.infrastructure.monitoring.recovery_metrics import adaptive_metrics_snapshot, render_adaptive_prometheus
from resolver.infrastructure.persistence.recovery_memory import (
    adaptive_cooldown_get,
    adaptive_cooldown_start,
    adaptive_diagnostic_plan,
    adaptive_failed_attempt_lookup,
    adaptive_failed_attempt_record_on,
    adaptive_feedback_record,
    adaptive_latest_feedback,
    adaptive_incident_view,
    adaptive_issue_escalation,
    adaptive_learning_stats,
    adaptive_memory_finalize,
    adaptive_memory_lookup,
    adaptive_memory_record,
    adaptive_persist_decision,
    adaptive_recovery_ensure_schema,
    adaptive_recovery_migrate,
    adaptive_runtime_restrictions,
    adaptive_stability_due,
    adaptive_process_stability_due,
    adaptive_stability_observe,
    adaptive_stability_project,
    adaptive_stability_schedule,
    adaptive_recovery_open_episode,
)

__all__ = [name for name in globals() if name.startswith("adaptive_") or name.startswith("render_")]
