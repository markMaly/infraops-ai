"""Domain contracts — pure data/protocols without infrastructure imports.

Additive union (P2 catalog/events/recovery + Phase 4 memory + Phase 6 healing + INT-001):
- Always export P2 capability/catalog/events/recovery + Phase 6 self-healing + incidents/smarthome.
- Hard: twin_predictive + twin_memory_evidence (INT-001 paired fold).
- Soft: memory + memory_catalog_bridge (Phase 4) via importlib when present.
"""
from __future__ import annotations

import importlib

from .capability import (
    CapabilityStamp,
    FeatureRunRecord,
    apply_capability_stamp,
    capability_stamp,
    feature_run_record,
    features_extended_from_runs,
    forbid_id_without_run,
    panel_ran,
)
from .catalog import (
    SCHEMA_VERSION,
    Asset,
    DependencyEdge,
    DomainFailure,
    ExecutionResult,
    IncidentRecord,
    KnowledgeRecord,
    OperatorApproval,
    PolicyDecisionRecord,
    PredictionRecord,
    RCAResult,
    RecoveryAction,
    RecoveryPlan,
    TelemetryObservation,
    VerificationEvidenceRecord,
)
from .events import (
    EVENT_SCHEMA_VERSION,
    InfrastructureEvent,
    clamp_event_authority,
    infrastructure_event,
    project_discovery_observation,
    project_grafana_pack,
    project_incident_correlated,
    project_incident_rca_assessed,
    project_many,
    project_recovery_outcome,
    project_smarthome_battery,
    project_smarthome_dependency,
    project_smarthome_health,
)
from .incident_ops import (
    CORRELATION_OWNER,
    INCIDENT_OPS_SCHEMA_VERSION,
    CausalRCARead,
    CorrelationClusterView,
    GrafanaIncidentHonesty,
    IncidentOpsFailure,
)
from .smarthome import (
    ACTUATION_BLOCKED_FAMILIES,
    LIVE_OBSERVE_FAMILIES,
    SCAFFOLD_FAMILIES,
    SMARTHOME_SCHEMA_VERSION,
    SmartHomeDependencySignal,
    SmartHomeDeviceSnapshot,
    SmartHomeFailure,
    SmartHomeFamilyHonesty,
    family_honesty_matrix,
)
from .twin_memory_evidence import (
    CapacityHistoryEvidence,
    HistoricalCorrelationEvidence,
    RecurrenceEvidence,
    TwinMemoryEvidenceBundle,
)
from .twin_predictive import (
    TWIN_PREDICTIVE_SURFACES,
    TwinPredictiveResult,
    available_result,
    unavailable_result,
)
from .recovery import (
    AdmissionDecision,
    FenceToken,
    IndependentEvidence,
    MutationOutcome,
    RecoveryDispatch,
    ReservationState,
)
from .self_healing import (
    SANDBOX_LIFECYCLE_STAGES,
    AdapterDryRunResult,
    CascadePrecheckEvidence,
    DryRunHealPlan,
    HealBudgetState,
    HealDiagnosis,
    HealObservation,
    HealSignal,
    HealVerifyResult,
    SimulatedHealAttempt,
    TwinScenarioStatus,
)
from .self_healing_events import HEAL_EVENT_TYPES

__all__ = [
    "SANDBOX_LIFECYCLE_STAGES",
    "ACTUATION_BLOCKED_FAMILIES",
    "AdapterDryRunResult",
    "AdmissionDecision",
    "Asset",
    "CORRELATION_OWNER",
    "CapabilityStamp",
    "CascadePrecheckEvidence",
    "CapacityHistoryEvidence",
    "CausalRCARead",
    "CorrelationClusterView",
    "DependencyEdge",
    "DomainFailure",
    "DryRunHealPlan",
    "EVENT_SCHEMA_VERSION",
    "ExecutionResult",
    "FenceToken",
    "FeatureRunRecord",
    "GrafanaIncidentHonesty",
    "HEAL_EVENT_TYPES",
    "HealBudgetState",
    "HealDiagnosis",
    "HealObservation",
    "HealSignal",
    "HealVerifyResult",
    "HistoricalCorrelationEvidence",
    "INCIDENT_OPS_SCHEMA_VERSION",
    "IncidentOpsFailure",
    "IncidentRecord",
    "IndependentEvidence",
    "InfrastructureEvent",
    "KnowledgeRecord",
    "LIVE_OBSERVE_FAMILIES",
    "MutationOutcome",
    "OperatorApproval",
    "PolicyDecisionRecord",
    "PredictionRecord",
    "RCAResult",
    "RecurrenceEvidence",
    "RecoveryAction",
    "RecoveryDispatch",
    "RecoveryPlan",
    "ReservationState",
    "SCAFFOLD_FAMILIES",
    "SCHEMA_VERSION",
    "SMARTHOME_SCHEMA_VERSION",
    "SimulatedHealAttempt",
    "SmartHomeDependencySignal",
    "SmartHomeDeviceSnapshot",
    "SmartHomeFailure",
    "SmartHomeFamilyHonesty",
    "TWIN_PREDICTIVE_SURFACES",
    "TelemetryObservation",
    "TwinMemoryEvidenceBundle",
    "TwinPredictiveResult",
    "TwinScenarioStatus",
    "VerificationEvidenceRecord",
    "apply_capability_stamp",
    "available_result",
    "capability_stamp",
    "clamp_event_authority",
    "family_honesty_matrix",
    "feature_run_record",
    "features_extended_from_runs",
    "forbid_id_without_run",
    "infrastructure_event",
    "panel_ran",
    "project_discovery_observation",
    "project_grafana_pack",
    "project_incident_correlated",
    "project_incident_rca_assessed",
    "project_many",
    "project_recovery_outcome",
    "project_smarthome_battery",
    "project_smarthome_dependency",
    "project_smarthome_health",
    "unavailable_result",
]

# Optional Phase 4 memory contracts — present on PR #30 tip, absent on main today.
try:
    _memory = importlib.import_module("resolver.domain.contracts.memory")
except ImportError:
    _memory = None
else:
    BehaviorBaseline = _memory.BehaviorBaseline
    CapacityForecastRecord = _memory.CapacityForecastRecord
    ConfidenceUncertaintyReport = _memory.ConfidenceUncertaintyReport
    EvidenceRecommendation = _memory.EvidenceRecommendation
    FingerprintRecurrenceObservation = _memory.FingerprintRecurrenceObservation
    HistoricalCorrelationFact = _memory.HistoricalCorrelationFact
    IncidentMemoryRecord = _memory.IncidentMemoryRecord
    LearningFeedback = _memory.LearningFeedback
    MEMORY_SCHEMA_VERSION = _memory.MEMORY_SCHEMA_VERSION
    MemoryFailure = _memory.MemoryFailure
    PredictiveSurfaceStatus = _memory.PredictiveSurfaceStatus
    RCAKnowledgeEntry = _memory.RCAKnowledgeEntry
    RemediationOutcomeMemory = _memory.RemediationOutcomeMemory
    new_incident_memory = _memory.new_incident_memory
    twin_dependent_predictive_statuses = _memory.twin_dependent_predictive_statuses
    __all__ = [
        *__all__,
        "BehaviorBaseline",
        "CapacityForecastRecord",
        "ConfidenceUncertaintyReport",
        "EvidenceRecommendation",
        "FingerprintRecurrenceObservation",
        "HistoricalCorrelationFact",
        "IncidentMemoryRecord",
        "LearningFeedback",
        "MEMORY_SCHEMA_VERSION",
        "MemoryFailure",
        "PredictiveSurfaceStatus",
        "RCAKnowledgeEntry",
        "RemediationOutcomeMemory",
        "new_incident_memory",
        "twin_dependent_predictive_statuses",
    ]

try:
    _bridge = importlib.import_module("resolver.domain.contracts.memory_catalog_bridge")
except ImportError:
    _bridge = None
else:
    incident_memory_event = _bridge.incident_memory_event
    incident_memory_to_catalog = _bridge.incident_memory_to_catalog
    project_memory_fact_event = _bridge.project_memory_fact_event
    rca_memory_event = _bridge.rca_memory_event
    rca_memory_to_catalog = _bridge.rca_memory_to_catalog
    remediation_to_knowledge_record = _bridge.remediation_to_knowledge_record
    __all__ = [
        *__all__,
        "incident_memory_event",
        "incident_memory_to_catalog",
        "project_memory_fact_event",
        "rca_memory_event",
        "rca_memory_to_catalog",
        "remediation_to_knowledge_record",
    ]

# Stable alphabetical __all__ when optional modules resolve (stack-friendly).
__all__ = sorted(set(__all__))
