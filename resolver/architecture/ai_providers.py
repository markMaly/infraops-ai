"""AI provider interfaces for hybrid local/cloud inference (XXXVI.7).

Recommendations never bypass deterministic safety validation.
Synthetic evidence must not be classified as production evidence.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class RemediationRecommendation:
    summary: str
    actions: tuple[str, ...]
    confidence: float
    evidence_class: str  # "production" | "hermetic" | "synthetic" | "unknown"
    provider: str
    requires_safety_validation: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)


def assert_not_synthetic_production_evidence(recommendation: RemediationRecommendation) -> None:
    if recommendation.evidence_class == "synthetic" and recommendation.metadata.get("treat_as_production") is True:
        raise ValueError("synthetic_evidence_cannot_be_production")
    if recommendation.evidence_class == "synthetic" and recommendation.requires_safety_validation is False:
        raise ValueError("synthetic_recommendation_must_require_safety_validation")


class AiInferenceProvider(ABC):
    @abstractmethod
    def recommend(self, incident: dict, *, knowledge: dict | None = None) -> RemediationRecommendation:
        raise NotImplementedError


class LocalInferenceProvider(AiInferenceProvider):
    """Local inference stub — returns hermetic recommendations only."""

    def recommend(self, incident: dict, *, knowledge: dict | None = None) -> RemediationRecommendation:
        return RemediationRecommendation(
            summary="local_inference_unavailable",
            actions=(),
            confidence=0.0,
            evidence_class="hermetic",
            provider="local",
            requires_safety_validation=True,
            metadata={"incident_id": incident.get("id"), "knowledge_keys": sorted((knowledge or {}).keys())},
        )


class CloudInferenceProvider(AiInferenceProvider):
    """Cloud inference stub — never auto-authorizes mutations."""

    def recommend(self, incident: dict, *, knowledge: dict | None = None) -> RemediationRecommendation:
        return RemediationRecommendation(
            summary="cloud_inference_deferred",
            actions=(),
            confidence=0.0,
            evidence_class="hermetic",
            provider="cloud",
            requires_safety_validation=True,
            metadata={"incident_id": incident.get("id")},
        )


class NullAiProvider(AiInferenceProvider):
    """Explicit no-AI path for deterministic Mode 1 recovery."""

    def recommend(self, incident: dict, *, knowledge: dict | None = None) -> RemediationRecommendation:
        return RemediationRecommendation(
            summary="ai_disabled",
            actions=(),
            confidence=0.0,
            evidence_class="hermetic",
            provider="null",
            requires_safety_validation=True,
            metadata={"incident_id": incident.get("id")},
        )
