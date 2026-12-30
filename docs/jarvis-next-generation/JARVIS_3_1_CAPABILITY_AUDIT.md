# JARVIS 3.1 capability audit

Maintained during implementation on `feature/jarvis-3-1-adaptive-recovery`.

## Adaptive recovery starting gaps

- Runtime called `recovery_strategy` and ignored `recovery_strategy_with_negatives`.
- `failed_attempt_blocks` treated a missing table as unblocked.
- `failed_attempt_record` opened a second SQLite writer inside `BEGIN IMMEDIATE` and swallowed errors.
- Failed-attempt identity used reservation prefixes rather than classified action IDs.
- No 5/30 minute stability projection, relapse cooldown, shadow mode, or Slovak decision section.
- Default rollout is now DISABLED. SHADOW records decisions without changing dispatch. ENFORCED applies fail-closed holds.

## Reused systems

Recovery orchestration, forward recovery quarantine, learning quality, runbook learning, troubleshooting catalog, digital twin, topology graph, change impact, multi-WAN intelligence, incident center UI, and the v238 generated-runtime embed path.

## Dependency intelligence

See `JARVIS_3_1_DEPENDENCY_AUDIT.md`. Physical adjacency remains distinct from logical dependency. `dependency_inference` stays false.

## Safety choices

Unavailable memory is not an empty successful history when adaptive recovery is enforced. Emergency Stop, authorization, and enrollment still decide writes. AI answers and simulations never grant execution. `production_go` stays false.
