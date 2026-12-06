# InfraOps AI Advanced Extension Roadmap (F33–F61)

Branch: `fix/f4-coverage-completion` (PR #2). Extends F01–F32; reuse shared engines—no parallel write paths.
Statuses: `done` | `partial` | `planned`. Physical acceptance defaults to `pending`.

## M7 – Multi-Agent Intelligence

| ID | Feature | Status | Existing coverage | Missing | Extend |
|----|---------|--------|-------------------|---------|--------|
| F33 | Multi-Agent Orchestration | partial | `agent_orchestrator`, domain adapters, runtime | Full worker fan-out per domain | runtime + orchestrator |
| F34 | Supervisor Arbitration | partial | `decision_supervisor`, executor_guard | Broader ownership conflict matrix | recovery_strategy / supervisor |
| F35 | Independent AI Reviewer | partial | `rca_review` AI review records | Second-model transport wiring | rca_review |
| F36 | Hypothesis Competition | partial | `rca_engine` competition helpers | Expected-symptom probes | rca_engine |
| F37 | Diagnostic Investigation | partial | `troubleshooting` info-gain planner | Cost meters across transports | troubleshooting |
| F38 | Agent Capability Registry | partial | `autonomous_registry` agent capabilities | Live availability heartbeats | autonomous_registry |

## M8 – Advanced Reliability Engineering

| ID | Feature | Status | Existing coverage | Missing | Extend |
|----|---------|--------|-------------------|---------|--------|
| F39 | Service Reliability Objectives | partial | `reliability_engineering` SLI/SLO | Budget-driven scheduling | synthetic_journeys |
| F40 | Reliability Regression | planned | topology/metric change evidence | Pre/post compare proposals | metric_correlation |
| F41 | SPOF Detection | partial | dependency SPOF analyzer | Power/auth shared-path sensors | change_impact / twin |
| F42 | Recovery Capability Assessment | partial | readiness matrix aggregator | Live mgmt/cred probes | recovery_readiness |
| F43 | Recovery Time Optimization | planned | episode recovery_seconds | MTTD/MTTDiag/approve/verify | runbook_learning |
| F44 | Resilience Scoring | partial | explained resilience score | Continuous score history | digital_twin |

## M9 – Autonomous Optimization

| ID | Feature | Status | Notes |
|----|---------|--------|-------|
| F45–F50 | Capacity/placement/waste/obs/network/cost | planned/partial | Extend capacity_prediction, monitoring_evidence, wan_health, cost_overview |

## M10 – AI Governance

| ID | Feature | Status | Existing coverage | Missing | Extend |
|----|---------|--------|-------------------|---------|--------|
| F51 | Decision Audit Ledger | partial | `decision_audit` | Prompt template versioning everywhere | ai_quality / journal |
| F52 | Behavior Regression | planned | model_registry / benchmarks | Full suite gates | continuous_learning |
| F53 | Tool Contract Validation | planned | runbook_adapters / executor_guard | Formal I/O schemas | executor_guard |
| F54 | Prompt Injection Defense | partial | untrusted evidence separator | Broader detectors | cloud_prompt_privacy |
| F55 | Autonomy Levels | partial | L0–L5 policy matrix | Domain wiring in runtime | autonomy_control |
| F56 | Self-Assessment / Degradation | partial | capability health → demotion | Verified restoration workflow | autonomy_control |

## M11 – Autonomous Infrastructure Operations

| ID | Feature | Status | Notes |
|----|---------|--------|-------|
| F57 | Device Onboarding | planned | Extend topology_inventory proposals |
| F58 | Decommissioning | planned | Extend change_impact retirement plans |
| F59 | Credential Lifecycle | planned | Extend credential_store + certificate_health |
| F60 | Autonomous Documentation | planned | Extend infrastructure_knowledge export |
| F61 | Event Timeline | partial | `event_timeline` over journal/stores | Clock uncertainty model |

## Safety invariants

- Only the authorized executor performs writes.
- Multi-agent agreement never substitutes for authorization.
- Reviewers cannot authorize execution or change safety policy.
- Emergency Stop, fencing, and independent verification apply at every autonomy level.
