# JARVIS Next Generation — Release Tracker

**Branch:** `feature/jarvis-next-generation`  
**Base:** `main` @ `65c1113` (includes merged V2.38 / PR #18)  
**Release PR:** draft [#19](https://github.com/markMaly/infraops-ai/pull/19) (single PR; do not merge without operator authorization)  
**Tip CI:** pending on BUG-FR + auth tip (await CI after push)  
**Prior verified tip:** green @ `50db0c7` (11/11) — FR-13…15 polish + tracker  
**Checksum bind:** regenerate after tip commit  
**Constraints:** no NUC deploy, no physical writes, no automatic production merge  
**Updated:** 2026-12-13 (Europe/Bratislava)  
**Capability audit:** `docs/jarvis-next-generation/CAPABILITY_AUDIT.md`  
**Acceptance:** `docs/jarvis-next-generation/ACCEPTANCE_EVIDENCE.md`  
**Release notes:** `docs/jarvis-next-generation/RELEASE_NOTES.md`

This is the **single in-repository release tracker** for all JARVIS Next Generation epics (FR-01…FR-15). Update this file on every meaningful commit; do not open additional PRs.

## Honest readiness (draft)

| Question | Answer |
|----------|--------|
| Draft PR ready for operator review? | **Partial** — BUG-FR-001…009 + auth hardening landed; tip CI not yet re-verified |
| Production merge ready? | **No** — keep draft; freeze; residuals remain; operator authorization required |
| NUC / physical ready? | **No** — unless user explicitly asks |
| Local regression (BUG-FR + auth) | green @ local tip (see latest commits) |
| Prior verified green tip (11/11) | `50db0c7478e66e30ded280c6f64fc7813400a3f9` |
| Content tip recorded in release-checksums | pending retip after auth/BUG-FR commits |

## Complete vs residual (release-scoped)

### Complete for draft #19 (acceptance evidence attached)

| Epic | Complete means (this draft) | Status |
|------|-----------------------------|--------|
| FR-01 | Audit + migration inventory + contracts | `partial` → release-scoped **complete**; monolith residual |
| FR-02 | Command Center + live inventory overlay | `partial` → release-scoped **complete**; index duplication residual |
| FR-03 | Auth session + Connection wizard | `partial` → release-scoped **complete** |
| FR-04 | Incident explanation claims façade | `partial` → release-scoped **complete**; correlator unify residual |
| FR-05 | Telemetry-gated capacity predictions | `partial` → release-scoped **complete** |
| FR-06 | Inferred links + live discovery merge | `partial` → release-scoped **complete**; SNMP collectors residual |
| FR-07 | WAN policy briefing (no V10 overwrite) | `partial` → release-scoped **complete** |
| FR-08 | Twin briefing + Topology card | `partial` → release-scoped **complete** |
| FR-09 | Versioned KB; no auto-retrain / no unverified runbooks | `partial` → release-scoped **complete** |
| FR-10 | Capability matrix + observe-only UI | `partial` → release-scoped **complete**; live adapters residual |
| FR-11 | Control-plane briefing | `partial` → release-scoped **complete** |
| FR-12 | Daily briefing + assistant bridge + JARVIS brief | `partial` → release-scoped **complete**; voice residual |
| FR-13 | Hybrid bridge + runtime hook + UI status + policy | `partial` → release-scoped **complete**; provider stubs residual |
| FR-14 | 2.38 align + freeze-true checksums + notes | `partial` → release-scoped **complete**; signing external |
| FR-15 | Tip CI green + acceptance evidence doc | `partial` → release-scoped **complete**; Playwright opt-in residual |

### Residuals (not claimed production-complete)

1. Flat resolver monolith + upgrade string-surgery sprawl  
2. `ui/index.html` ↔ `ux-overhaul.js` duplication drift  
3. Multiple incident correlators (explanations are a façade only)  
4. Hue/Nanoleaf/Tapo/Nuki dedicated live adapters  
5. `AiInferenceProvider.recommend` hermetic stubs; dual budget ledgers  
6. Default-CI Playwright (still opt-in)  
7. Live hardware / NUC acceptance (blocked by freeze)

## Status legend

| Status | Meaning |
|--------|---------|
| `queued` | Not started on this branch |
| `in_progress` | Active implementation |
| `partial` | Substantial work; residuals remain (may still be release-scoped complete) |
| `done` | Implemented + meaningful tests; **no material residual** for this epic |
| `blocked` | Explicitly blocked (document reason) |

> None of FR-01…FR-15 are marked `done` yet: each has a documented residual. Release-scoped acceptance is tracked in `ACCEPTANCE_EVIDENCE.md`.

## Epic matrix

| Epic | Title | Status | Primary surfaces | Tests / evidence | Notes / residuals |
|------|-------|--------|------------------|------------------|-------------------|
| FR-01 | Architecture & clean code | `partial` | audit, migration framework, contracts | `test_migration_framework.py`, `test_jarvis_api_contracts.py` | Monolith + upgrade sprawl residual |
| FR-02 | Complete JARVIS UI redesign | `partial` | `ux-overhaul.js` live overlay | Playwright E2E, mock discovery | Index duplication residual |
| FR-03 | Authentication & onboarding | `partial` | auth + Connection wizard | auth + Playwright | Residual: deeper IdP polish only |
| FR-04 | Intelligent incident management | `partial` | `incident_explanations.py` | `test_incident_explanations.py` | Correlator unification residual |
| FR-05 | Predictive monitoring | `partial` | `capacity_predictions` | `test_capacity_predictions_use_case.py` | Richer UI presentation residual |
| FR-06 | Dynamic infrastructure topology | `partial` | topology + discovery overlay | discovery + topology tests | Live SNMP/ARP collectors residual |
| FR-07 | Autonomous network optimization | `partial` | `wan_policy_brief.py` | `test_wan_policy_brief.py` | Intentional: no V10 overwrite |
| FR-08 | Infrastructure Digital Twin | `partial` | `digital_twin_brief.py` | `test_digital_twin_brief.py` | Full twin platform residual |
| FR-09 | Continuous learning | `partial` | `knowledge_versioning.py` | `test_knowledge_versioning.py` | Intentional: no online retrain |
| FR-10 | Smart Home Intelligence | `partial` | `smart_home_capabilities.py` | `test_smart_home_capabilities.py` | Non-Fibaro live adapters residual |
| FR-11 | Self-healing control plane | `partial` | `control_plane_brief.py` | `test_control_plane_brief.py` | Cluster CP residual |
| FR-12 | Personal AI assistant | `partial` | `daily_briefing.py`, bridge | `test_daily_briefing.py`, bridge tests | Voice / personal_* residual |
| FR-13 | Hybrid AI | `partial` | bridge, runtime hook, Hybrid UI | `test_jarvis_ai_bridge.py`, hybrid tests | Provider recommend stubs residual |
| FR-14 | Release engineering | `partial` | preflight 2.38, checksums, notes | `test_phase39_release_engineering.py` | Signing = operator git tags |
| FR-15 | Quality & acceptance | `partial` | CI + `ACCEPTANCE_EVIDENCE.md` | tip CI green @ `50db0c7` (11/11) | Playwright default-CI residual |

## Definition of Done (release)

- [x] Exactly one feature release PR (this branch / draft #19)
- [ ] All 15 epics `done` or explicitly `blocked` with reason *(currently all `partial` with residuals listed)*
- [ ] No duplicated implementations for the same responsibility *(known residuals documented)*
- [x] No known unresolved critical/high-severity defects on tip CI
- [x] All required CI checks green on verified tip `50db0c7` (docs-only follow-ups may move HEAD)
- [x] Existing production behavior preserved (safety gates, empty PRODUCTION_* registries)
- [x] Feature-specific acceptance evidence attached
- [x] Live hardware verification clearly distinguished from simulated testing
- [x] Production deployment remains subject to operator authorization — **do not merge**

## Decision log

| Date | Decision |
|------|----------|
| 2026-12-12 | Start from latest `main` (V2.38 merged). Single branch `feature/jarvis-next-generation`. Draft PR only. |
| 2026-12-12 | UI boot: under `'use strict'`, new Command Center page handlers must be function declarations (not undeclared assignments). |
| 2026-12-12 | No NUC / physical writes. Staging grafana secret remains local placeholder (`staging-local-only-change-me`). |
| 2026-12-12 | Capability audit matrix imported; prioritize hybrid/assistant runtime wiring over new parallel modules. |
| 2026-12-12 | `resolver_ai` calls Hybrid AI Engine via globals `hybrid_advisory_report` when injected; no `from resolver.` in runtime. |
| 2026-12-12 | Playwright Topology click scoped to `#main` to avoid nav vs tab strict-mode clash. |
| 2026-12-12 | Tip CI green @ `ce0ac0c` (11/11) after FR-09/10/live-catalog/FR-12. |
| 2026-12-12 | FR-13…15 polish: hybrid policy/UI, preflight 2.38, freeze-true checksums, acceptance + release notes; tracker states honest complete vs residual. |
| 2026-12-12 | Epics stay `partial` until residuals are cleared or explicitly `blocked` — release-scoped complete ≠ production `done`. |
| 2026-12-13 | Tip CI green @ `50db0c7` (11/11). Draft ready for operator review; still no merge/NUC. |

## Commit plan (logical slices)

1. Tracker + FR-01 audit baseline + UI strict-mode boot fix  
2. FR-01 migration framework + archive obsolete phase status docs  
3. FR-02 dashboard / mobile / a11y completion slices  
4. FR-03…FR-13 capability gap fills (dependency order)  
5. FR-14 version/SHA + release notes + checksum bind  
6. FR-15 tip CI green + acceptance evidence  
7. FR-13…15 polish + honest complete/residual tracker refresh  
