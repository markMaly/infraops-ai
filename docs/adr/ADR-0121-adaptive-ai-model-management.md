# ADR-0121: JI-12.1 Adaptive AI Model Management

- Status: Accepted
- Date: 2026-12-25
- Parent capability: JI-12 Hybrid AI Optimization
- Related capability: JI-13 Continuous Verification

## Decision

Adaptive AI Model Management is implemented as JI-12.1, an extension of the existing operator-managed `model_registry.py` and Hybrid AI engine. JI-13 retains its existing meaning: continuous, independent recovery verification where HTTP 200 is insufficient evidence.

The registry remains the single model-management authority. Provider discovery is an explicit read-only port and adapter boundary. Model identity remains digest-bound; lifecycle changes are durable and operator-visible; capability selection is advisory and falls back to deterministic Mode 1 when no validated model is available. The existing `hybrid_ai_token_usage` ledger remains the only token and cloud-budget authority.

## Constraints

- No automatic model download, training, shell execution, mutation authorization, or production promotion.
- No second registry, routing engine, or budget ledger.
- Provider and model evidence is observational until independently benchmarked and explicitly selected.
- Retired models cannot be reactivated; quarantined models cannot be selected.
- Existing local model registration, promotion, rollback, and managed Ollama digest checks remain backward compatible.

## Consequences

The registry now exposes provider inventory, model capabilities, lifecycle history, and a hot-read management snapshot. Hybrid AI status can include this snapshot without changing routing or budget semantics. A missing or untrusted capability result is represented as deterministic fallback rather than inferred availability.
