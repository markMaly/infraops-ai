# InfraOps AI Next-Gen Roadmap (F01–F32)

Branch: `fix/f4-coverage-completion`. Software completeness is tracked separately from physical lab acceptance.
Statuses: `done` | `partial` | `planned`. Physical acceptance defaults to `pending` unless noted.

## Phase A

| ID | Feature | Status | Existing coverage | Missing | Dependencies | Security | Tests | Deploy | Physical | Blockers |
|----|---------|--------|-------------------|---------|--------------|----------|-------|--------|----------|----------|
| F01 | Living Digital Twin | partial | `digital_twin`, `topology_*`, `topology_graph_at` / `digital_twin_at`, `/topology` | Multi-domain collectors (Docker/systemd/storage/DNS/CF/smart-home) as first-class nodes | Topology workers | Evidence vs confirmed physical must stay distinct | partial | v235 | pending | Live terse-output acceptance |
| F02 | Dynamic Dependency Graph | partial | `change_impact`, `INFRAOPS_DEPENDENCY_EDGE_KINDS`, redundancy OR groups, cycle detection | Broader recovery-order compiler across all adapters | F01 enrollment | Observed topology never becomes policy | partial | v235 | pending | Misconfigured cycles fail closed |
| F03 | Blast Radius Engine | partial | enriched `change_impact`, `enrolled_write_impact_gate`, network-auto gate wiring | Broader write-path coverage beyond network-auto | F02 | Fail closed on unknown/critical/recovery loss | partial | v235 | pending | Remaining legacy executor auth ownership |
| F04 | Configuration Intelligence | partial | `config_drift_classify`, desired-state compliance | Full semantic firewall/VLAN/DNS/route readers | Topology/compliance RPC | Stale ≠ compliant | partial | v235 | pending | Line-count drift still secondary evidence |
| F07 | Synthetic Journeys | partial | `synthetic_journeys`, `/synthetic-journeys` | More journey catalogs + SLO aggregation | Probe enrollments | Non-destructive probes only | partial | v235 | pending | Probe ≠ full path proof |
| F08 | Alert Correlation / Storm | partial | `storm_parent_links`, bounded first-write deferral | Durable parent episode store / reevaluation loop | F02 | Never suppress unrelated children | partial | v235 | pending | Hardcoded heuristic deps |
| F15 | Knowledge Graph | partial | `knowledge_graph_projection` in knowledge bag | Richer historical query API | F01/F04 outcomes | `authority: none` | partial | v235 | pending | Dual bridge stores |
| F16 | Case-Based Reasoning | partial | `explain_retrieval_decision` / `record_retrieval_decision` | Telemetry-aware similarity | F15/F17 | Historical success ≠ write authority | partial | v235 | pending | Vocabulary false negatives |
| F17 | Failed Attempt Memory | partial | `failed_attempt_memory` + strategy negatives | Broader runtime record sites on escalate/verify-fail | Outcomes schema | Contextual only; no fingerprint-wide bans | partial | v235 | pending | Wire all escalate paths |

## Phase B

| ID | Feature | Status | Existing coverage | Notes |
|----|---------|--------|-------------------|-------|
| F05 | Adaptive Anomaly Detection | partial | metric correlation / capacity | No seasonal baselines authorization path |
| F06 | Failure Prediction | partial | `predictive_prevention`, capacity | Accuracy gating before preventive writes |
| F09 | Predictive Maintenance | partial | `preventive_maintenance` | Window/criticality already partial |
| F10 | Change Planning Engine | planned | multi-step repair plans | Durable change lifecycle needed |
| F11 | Simulation / Dry Run | partial | `/topology-simulate` | Reject weak topology evidence |
| F12 | Declarative Desired State | partial | `desired_state` YAML/JSON enrollment | Typed ops only |
| F14 | Canary / Progressive Rollout | planned | DNS redundancy scenarios | Halt on health degrade |

## Phase C

| ID | Feature | Status | Existing coverage | Notes |
|----|---------|--------|-------------------|-------|
| F18 | AI Model Router | partial | local/cloud transport, quality | Offline emergency mode |
| F19 | Continuous Learning Pipeline | partial | `continuous_learning`, training privacy | No auto-promotion |
| F20 | Decision Quality Calibration | partial | `ai_quality`, replay fixtures | Isolated eval env |
| F21 | Disaster Recovery Orchestrator | partial | recovery scenarios/readiness | External manifests |
| F22 | Backup Intelligence | partial | sqlite backup ops docs | Restore validation ≠ backup success |
| F23 | Dynamic AI Compute | partial | `ai_power`, local AI probe | WoL hysteresis |

## Phase D

| ID | Feature | Status | Existing coverage | Notes |
|----|---------|--------|-------------------|-------|
| F13 | Firmware / Update Mgmt | planned | certificate/maintenance helpers | Vendor trust + policy |
| F24 | Energy Optimization | partial | `ai_power` | Critical availability first |
| F25 | WAN Optimization | partial | WAN health/recovery/routing | No blind RouterOS overwrite |
| F26 | Security Posture | planned | compliance + drift signals | Isolation needs dedicated auth |
| F27 | Command Center UI | partial | `ui/index.html` topology/resolver | Extend existing UI |
| F28 | NL Infrastructure Assistant | planned | knowledge prompt context | Evidence-backed answers |
| F29 | NL Change Requests | planned | — | Structured proposals only |
| F30 | Health Scores | planned | readiness snapshots | Missing evidence lowers confidence |
| F31 | Daily Briefing | planned | — | Configurable channels |
| F32 | Chaos / Incident Replay Lab | partial | `chaos_lab`, synthetic replay | Never default to production |

## Cross-cutting DoD checklist

Every feature requires: durable state, audit logs, explicit authorization, identity validation, fencing, idempotency, concurrency control, bounded retries, Emergency Stop, independent verification, credential hygiene, migration compatibility, graceful degradation, metrics, automated tests.

No AI capability may bypass executor security. Physical acceptance remains a separate gate (`docs/p0-p1-status-matrix.md`).
