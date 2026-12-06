# JARVIS Advanced Autonomy Roadmap (F105–F140)

Branch: `fix/f4-coverage-completion`. Extends F01–F104; continues into F141–F200.
Statuses: `done` | `partial` | `planned`. Physical acceptance defaults to `pending`.
Inventory is architectural context, not enrollment authorization.

## M19 – Autonomous Diagnostic Intelligence

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F105 | Deterministic Troubleshooting Compiler | partial | `advanced_diagnostics.compile_runbook` over troubleshooting |
| F106 | Adaptive Diagnostic Depth | partial | `select_diagnostic_depth` over workflow selection |
| F107 | End-to-End Packet Path Reconstruction | partial | `reconstruct_packet_path` over connectivity_investigation |
| F108 | DNS Resolution Chain Investigation | partial | `investigate_dns_chain` over technitium_fleet |
| F109 | Infrastructure Evidence Conflict Resolver | partial | `resolve_evidence_conflicts` over incident_evidence_confidence |
| F110 | Diagnostic Evidence Replay | partial | `replay_diagnostic_evidence` observational only |

## M20 – Infrastructure Simulation Lab

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F111 | Personalized Infrastructure Sandbox | partial | `infrastructure_simulation.sandbox_model` |
| F112 | Network Failure Simulation | partial | `simulate_network_failure` |
| F113 | DNS and Monitoring Failure Simulation | partial | `simulate_dns_monitoring_failure` |
| F114 | Recovery Strategy Tournament | partial | `tournament_rank_strategies` |
| F115 | Infrastructure Change Impact Sandbox | partial | `simulate_change_impact` over change_impact |
| F116 | Historical Incident Simulation Generator | partial | `generate_incident_scenario` sanitized fixtures |

## M21 – Advanced Operational Memory

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F117 | Infrastructure Temporal Knowledge | partial | `operational_memory_advanced.temporal_query` |
| F118 | Successful Strategy Memory | partial | `record_successful_strategy` never authorizes writes |
| F119 | Contextual Failure Memory | partial | `record_failed_strategy` |
| F120 | Operational Knowledge Consolidation | partial | `consolidate_knowledge` review-gated |
| F121 | Knowledge Freshness and Forgetting | partial | `invalidate_stale_knowledge` |
| F122 | Infrastructure Decision Memory | partial | `record_decision` no invented history |

## M22 – Infrastructure Independence

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F123 | Offline Emergency Operating Mode | partial | `offline_independence.offline_emergency_mode` |
| F124 | Independent Control Plane Watchdog | partial | `control_plane_watchdog` over independent_watchdog |
| F125 | Independent Emergency DNS Readiness | partial | `personal_automation.emergency_dns_readiness` |
| F126 | Power Failure Recovery Sequencing | partial | `power_recovery_sequence` observe-before-start |
| F127 | Local Management Access Recovery | partial | `management_access_recovery` |
| F128 | Offline Recovery Package | partial | `build_recovery_package` no plaintext credentials |

## M23 – Personal Automation Engine

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F129 | Event-Driven Personal Automation | partial | `evaluate_automation_rule` notify ≠ execute |
| F130 | Visual Automation Builder | partial | `validate_automation_draft` typed actions only |
| F131 | Infrastructure Profiles | partial | `apply_infrastructure_profile` never bypass Stop |
| F132 | Context-Aware Notification Intelligence | partial | `classify_notification` |
| F133 | Intelligent Maintenance Preparation | partial | `prepare_maintenance` no auto-start |
| F134 | Apple Shortcuts Integration | partial | `shortcuts_safe_actions` no write tokens |

## M24 – Platform Reliability and Engineering

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F135 | Event Ledger Integrity Verification | partial | `platform_reliability.verify_event_ledger` |
| F136 | Durable Internal Job Scheduler | partial | `durable_job_scheduler` |
| F137 | Database Lifecycle Management | partial | `database_lifecycle` |
| F138 | Deployment Preflight and Health Gates | partial | `deployment_preflight` / `deployment_postflight` |
| F139 | Platform Self-Diagnostics | partial | `platform_self_diagnostics` |
| F140 | Production Readiness Evidence Registry | partial | `production_readiness_registry` |

## Implementation priority (this batch)

1. Phase M: F123, F124, F127, F128, F135–F140
2. Phase N: F105–F110
3. Phase O: F117–F122
4. Phase P: F111–F116
5. Phase Q: F125, F126, F129–F134

## Safety invariants

- Emergency Stop, exact identity, enrollment, fencing, audit, write exclusion, independent verification.
- Operational memory and AI confidence never grant execution authority.
- Simulation is never physical acceptance evidence.
- Replay never re-executes physical operations.
- Offline mode disables unavailable verification/authorization paths.
- Emergency DNS must be deliberately provisioned; no silent external redirect.
- Profiles never disable critical monitoring or bypass Emergency Stop.
