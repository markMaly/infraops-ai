# JARVIS Next Generation — Release Tracker

**Branch:** `feature/jarvis-next-generation`  
**Base:** `main` @ `65c1113` (includes merged V2.38 / PR #18)  
**Release PR:** draft [#19](https://github.com/markMaly/infraops-ai/pull/19) (single PR; do not merge without operator authorization)  
**Tip CI:** green @ `ce0ac0c` (11/11)  
**Constraints:** no NUC deploy, no physical writes, no automatic production merge  
**Updated:** 2026-12-12 (Europe/Bratislava)  
**Capability audit:** `docs/jarvis-next-generation/CAPABILITY_AUDIT.md`

This is the **single in-repository release tracker** for all JARVIS Next Generation epics (FR-01…FR-15). Update this file on every meaningful commit; do not open additional PRs.

## Priority queue (from capability audit)

1. Wire Hybrid AI Engine + Infrastructure Assistant into runtime (FR-13 / FR-12) — **partial** (bridge + daily briefing landed)
2. Reduce UI catalog duplication; prefer live discovery/topology evidence (FR-02 / FR-06) — **partial** (live overlay landed)
3. Unify incident correlators behind one façade (FR-04) without parallel engines
4. Predictive `/capacity-predictions` presentation + telemetry gates (FR-05)
5. Version/release alignment + tip CI green (FR-14 / FR-15)

## Status legend

| Status | Meaning |
|--------|---------|
| `queued` | Not started on this branch |
| `in_progress` | Active implementation |
| `partial` | Substantial prior art on main; gaps remain |
| `done` | Implemented + meaningful tests; acceptance evidence attached |
| `blocked` | Explicitly blocked (document reason) |

## Epic matrix

| Epic | Title | Status | Primary surfaces | Tests / evidence | Notes / blockers |
|------|-------|--------|------------------|------------------|------------------|
| FR-01 | Architecture & clean code | `in_progress` | `resolver/{domain,application,infrastructure,presentation,architecture}`, `scripts/architecture_boundaries.py`, `upgrades/migration_framework.py`, `resolver/domain/contracts/jarvis_api.py` | `test_migration_framework.py`, `test_jarvis_api_contracts.py` | Audit published; migration inventory; PHASE archive; typed API contracts at integration boundary |
| FR-02 | Complete JARVIS UI redesign | `in_progress` | `ux-overhaul.js` live inventory overlay | Playwright E2E, mock discovery fixtures | Inventory prefers `/intelligent-discovery` + `/topology`; static `DEVICE_CATALOG` is fallback only |
| FR-03 | Authentication & onboarding | `in_progress` | `admin_browser_auth.py`, guided Integrations wizard in `ux-overhaul.js` | auth tests + Playwright integrations | Session auth solid; interactive Connection wizard (choose→credentials→test→capabilities) |
| FR-04 | Intelligent incident management | `in_progress` | `incident_explanations.py` + UI claim cards | `test_incident_explanations.py` | Human-readable Confirmed/Hypothesis/Unknown explanations; no parallel resolver |
| FR-05 | Predictive monitoring | `in_progress` | `capacity_predictions.py` use case + contracts | `test_capacity_predictions_use_case.py` | Telemetry-gated forecasts; empty when disabled — never invented |
| FR-06 | Dynamic infrastructure topology | `in_progress` | topology UI + discovery overlay | topology + discovery tests | Live assets merge into inventory; inferred links labeled; never fabricated presence |
| FR-07 | Autonomous network optimization | `in_progress` | `wan_policy_brief.py` + existing WAN modules | `test_wan_policy_brief.py` | Starlink preferred / Teltonika failover briefing; never overwrites Multi-WAN V10 |
| FR-08 | Infrastructure Digital Twin | `in_progress` | `digital_twin_brief.py`, topology twin card | `test_digital_twin_brief.py` | Observed vs desired briefing; blast radius claims; UI twin card on Topology tab |
| FR-09 | Continuous learning | `in_progress` | `knowledge_versioning.py`, `continuous_learning.py` | `test_knowledge_versioning.py` | Versioned KB; unverified AI suggestions never executable; `automatic_retraining=False` |
| FR-10 | Smart Home Intelligence | `in_progress` | `smart_home_capabilities.py` + Smart Home UI | `test_smart_home_capabilities.py` | Capability matrix (Fibaro…Homebridge optional); writes unsupported; sensitive ops policy-gated |
| FR-11 | Self-healing control plane | `in_progress` | `control_plane_brief.py` + watchdog/ready | `test_control_plane_brief.py` | Worker/ready/stop briefing; restart-loop prevention flagged |
| FR-12 | Personal AI assistant | `in_progress` | `daily_briefing.py`, assistant UI tab | `test_daily_briefing.py`, bridge tests | Daily briefing composes incidents/WAN/control-plane; JARVIS tab shows overnight brief |
| FR-13 | Hybrid AI | `in_progress` | `hybrid_ai_engine.py`, `jarvis_ai_bridge.py`, `runtime.resolver_ai` | `test_hybrid_ai_engine_v238.py`, `test_jarvis_ai_bridge.py` | `resolver_ai` prefers Hybrid Engine when available; legacy fallback preserved |
| FR-14 | Release engineering | `in_progress` | `deploy/`, `scripts/release_artifacts.py`, preflight | phase39 release tests | pyproject `2.38.0`; tip checksums after green CI |
| FR-15 | Quality & acceptance | `in_progress` | `tests/`, Playwright, architecture CI | tip CI green @ `ce0ac0c` (11/11) | New FR-09/10/12 unit coverage landed; keep green on further slices |

## Definition of Done (release)

- [ ] Exactly one feature release PR (this branch)
- [ ] All 15 epics `done` or explicitly `blocked` with reason
- [ ] No duplicated implementations for the same responsibility
- [ ] No known unresolved critical/high-severity defects
- [ ] All required CI checks green on the exact final commit
- [ ] Existing production behavior preserved (safety gates, empty PRODUCTION_* registries)
- [ ] Feature-specific acceptance evidence attached
- [ ] Live hardware verification clearly distinguished from simulated testing
- [ ] Production deployment remains subject to operator authorization — **do not merge**

## Decision log

| Date | Decision |
|------|----------|
| 2026-12-12 | Start from latest `main` (V2.38 merged). Single branch `feature/jarvis-next-generation`. Draft PR only. |
| 2026-12-12 | UI boot: under `'use strict'`, new Command Center page handlers must be function declarations (not undeclared assignments). |
| 2026-12-12 | No NUC / physical writes. Staging grafana secret remains local placeholder (`staging-local-only-change-me`). |
| 2026-12-12 | Capability audit matrix imported; prioritize hybrid/assistant runtime wiring over new parallel modules. |
| 2026-12-12 | `resolver_ai` calls Hybrid AI Engine via globals `hybrid_advisory_report` when injected (upgrade/tests); no `from resolver.` in runtime (artifact provenance). |
| 2026-12-12 | Playwright Topology click scoped to `#main` to avoid nav vs tab strict-mode clash. |
| 2026-12-12 | Tip CI green @ `f445fb0` (11/11). Continue FR-03…FR-15 on draft PR #19 only. |
| 2026-12-12 | Tip CI green @ `af0f8d2` (11/11). Continue FR-09 learning versioning, FR-10 capability discovery, live catalog (FR-02/06), FR-12 briefing. |
| 2026-12-12 | Knowledge versions store verified outcomes only; unverified suggestions cannot become runbooks. |
| 2026-12-12 | Infrastructure inventory overlays live discovery before static DEVICE_CATALOG fallback. |
| 2026-12-12 | Tip CI green @ `ce0ac0c` (11/11) after FR-09/10/live-catalog/FR-12 slice. |

## Commit plan (logical slices)

1. Tracker + FR-01 audit baseline + UI strict-mode boot fix  
2. FR-01 migration framework + archive obsolete phase status docs  
3. FR-02 dashboard / mobile / a11y completion slices  
4. FR-03…FR-13 capability gap fills (dependency order)  
5. FR-14 version/SHA + release notes + checksum bind  
6. FR-15 tip CI green + acceptance evidence  
