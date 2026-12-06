# JARVIS Autonomous Self-Healing Roadmap (F141–F200)

Branch: `fix/f4-coverage-completion`. Extends F01–F140 for continuous diagnosis and recovery.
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

## M26–M31 (planned batches)

| ID range | Theme | Status |
|----------|-------|--------|
| F147–F152 | MikroTik self-healing | planned |
| F153–F158 | Starlink / Teltonika WAN self-healing | planned |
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
