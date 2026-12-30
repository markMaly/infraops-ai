# JARVIS 3.1 implementation report

## Implemented

Adaptive recovery memory, failed-attempt consultation, post-repair stability, deterministic decisions, bounded diagnostic budget, orchestration guards, learning statistics, Slovak incident and learning UI, low-cardinality metrics, Grafana dashboard JSON, generated-runtime embed, and DISABLED/SHADOW/ENFORCED rollout.

Dependency intelligence extends existing topology, twin, change-impact, correlation, and multi-WAN evidence. It adds a persisted graph, confidence mapping, group operators, cascade classification, isolated simulation, recovery order with cycle stop, learning candidates, resilience report, map UI, and deterministic Slovak answers.

## Modified files

`resolver/adaptive_recovery.py`, `resolver/dependency_intelligence.py`, `resolver/runtime.py`, `resolver/learning_quality.py`, `resolver/recovery_strategy.py`, `resolver/operator_config.py`, `upgrades/upgrade-infraops-v238.py`, UI modules and `ui/index.html`, Grafana JSON, tests, and the delivery documents in this folder.

## Database

New adaptive tables and `di_*` tables are created with `IF NOT EXISTS`. Existing records are preserved. Failed-attempt writes use the outer transaction connection.

## Runtime

Package functions and the flattened generated agent share the same decision functions. Default adaptive mode is DISABLED.

## Limitations

See the test reports. Merge readiness remains HOLD. This is not production authorization.
