# JARVIS Autonomous Self-Healing Roadmap (F141–F200)

Branch: `fix/f4-coverage-completion`. Extends F01–F140 (`docs/f105-f140-roadmap.md`) for continuous diagnosis and recovery.
Statuses: `done` | `partial` | `planned`. Physical acceptance defaults to `pending`.
Inventory is architectural context, not enrollment authorization.

## M25 – Autonomous Problem Discovery

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F141 | Continuous Infrastructure Inspection | partial | `continuous_inspection` proactive enrolled checks |
| F142 | Autonomous Hidden Problem Detection | partial | `hidden_problem_detection` beyond Grafana rules |
| F143 | Infrastructure Root Cause Discovery | partial | `root_cause_discovery` over `root_cause` + topology |
| F144 | Automatic Diagnostic Workflow Selection | partial | `diagnostic_workflow_selection` over troubleshooting |
| F145 | Incident Evidence Confidence Engine | partial | `incident_evidence_confidence` freshness/classes |
| F146 | Autonomous Recovery Eligibility | partial | `recovery_eligibility` over `autonomy_control` |

## M26 – MikroTik Self-Healing

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F147 | MikroTik Router Health Recovery | partial | `mikrotik_router_health` no generic reboot |
| F148 | MikroTik Switch Port Recovery | partial | `mikrotik_port_recovery` over `network_recovery` |
| F149 | MikroTik PoE Recovery | partial | `mikrotik_poe_recovery` mapped endpoints only |
| F150 | MikroTik Configuration Drift Recovery | partial | `mikrotik_config_drift_recovery` property-level |
| F151 | MikroTik Script and Scheduler Recovery | partial | `mikrotik_script_recovery` reviewed scripts only |
| F152 | MikroTik Management Path Protection | partial | `mikrotik_management_path` pre-change gate |

## M27 – Starlink and Teltonika WAN Self-Healing

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F153 | Autonomous WAN Failure Diagnosis | partial | `wan_autonomous_healing.wan_failure_diagnosis` |
| F154 | Starlink Degradation Intelligence | partial | `starlink_degradation` no continuous reboot |
| F155 | Teltonika 5G Recovery | partial | `teltonika_recovery` reconnect before restart |
| F156 | Multi-WAN Failover Verification | partial | `multiwan_failover_verify` no competing controller |
| F157 | WAN Performance Recovery | partial | `wan_performance_recovery` no AI-only queue writes |
| F158 | Complete Internet Outage Recovery | partial | `complete_internet_outage` no queued write replay |

## M28–M31 (planned batches)

| ID range | Theme | Status |
|----------|-------|--------|
| F159–F164 | Zyxel Wi-Fi self-healing | planned |
| F165–F170 | Technitium DNS self-healing | planned |
| F171–F176 | Monitoring / Linux self-healing | planned |
| F177–F200 | QNAP/media and remaining autonomy | planned |

## Safety invariants

- Do not rely exclusively on Grafana alerts or manual requests.
- Never fabricate observations; AI confidence cannot replace physical evidence.
- Do not restart multiple downstream services when one upstream failure explains them.
- Automatic recovery requires exact identity, enrollment, fencing, Emergency Stop clear, verification and physical acceptance where required.
- Never generate and execute arbitrary RouterOS/AI scripts; never reboot CCR2004 as a generic first step.
- Never bounce core uplinks/management without an independent recovery path.
- Dual DNS: never restart both simultaneously during routine recovery.
- Complete Internet outage: operate locally; never replay queued physical writes.
- Never factory-reset Smart Home devices or disable Cloudflare Access to recover tunnels.
