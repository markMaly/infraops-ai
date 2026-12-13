# JARVIS Next Generation — Acceptance Evidence

**PR:** draft [#19](https://github.com/markMaly/infraops-ai/pull/19)  
**Branch:** `feature/jarvis-next-generation`  
**Tip verified green:** `50db0c7` (11/11)  
**Prior feature tip green:** `ce0ac0c` (11/11)  
**Checksum content tip:** `96b0637`  
**Constraints:** draft only; no merge; no NUC; no physical writes

This document separates **release-scoped complete** work from **honest residuals**. Simulated/hermetic evidence is never equated with live hardware verification.

## Release-scoped complete (draft #19)

| Epic | Evidence | Notes |
|------|----------|-------|
| FR-01 | `FR01_AUDIT.md`, migration framework, API contracts tests | Audit + layered scaffolding; monolith residual documented |
| FR-02 | Command Center UX, live inventory overlay, Playwright contracts | Static catalog is fallback only |
| FR-03 | Session auth + guided Connection wizard | Interactive choose→credentials→test→capabilities |
| FR-04 | `incident_explanations` + UI claim cards | No parallel resolver engine |
| FR-05 | `capacity_predictions` use case + telemetry gates | Empty/unavailable when disabled — never invented |
| FR-06 | Inferred-link labeling + live discovery/topology merge | Presence never fabricated |
| FR-07 | `wan_policy_brief` | Advisory; does not overwrite Multi-WAN V10 |
| FR-08 | `digital_twin_brief` + Topology twin card | Observed vs desired; authority none |
| FR-09 | `knowledge_versioning` + continuous_learning flags | Verified outcomes only; `automatic_retraining=False`; BUG-FR-001 composite PK retains historical versions |
| BUG-FR-001…009 | `tests/test_bug_fr_001_009_regression.py` | Knowledge PK, strict verified flags, sanitized prompt, local-only no cloud, typed failures, stale capacity, unknown health, WAN policy authority, Bratislava overnight window, migration ledger |
| Auth hardening | `tests/test_admin_browser_auth.py` | CSRF header mandatory for mutations; hashed session ids; SQLite rate limit; origin gate wired in v238 upgrade |
| FR-10 | `smart_home_capabilities` + Smart Home UI | Writes unsupported; Homebridge optional |
| FR-11 | `control_plane_brief` | Restart-loop prevention flagged |
| FR-12 | `daily_briefing` + JARVIS overnight brief + assistant bridge | Grounded Confirmed/Hypothesis/Unknown |
| FR-13 | `jarvis_ai_bridge`, runtime globals hook, Hybrid UI status, `hybrid_runtime_policy` | Legacy transport fallback preserved |
| FR-14 | pyproject/`production.config`/preflight **2.38**, release artifacts freeze=true | Signing remains operator git tags |
| FR-15 | Tip CI 11/11 @ `ce0ac0c`; expanded unit coverage | Playwright still opt-in |

## Residuals (explicit — not claimed done)

| Residual | Why it remains | Risk |
|----------|----------------|------|
| Flat `resolver/*.py` monolith + upgrade string-surgery | Out of scope to fully layer in this draft | Medium — future FRs should prefer idempotent helpers |
| `ui/index.html` vs `ux-overhaul.js` duplication | Live overlay landed in overhaul; index still carries legacy surfaces | Medium drift |
| Incident correlator unification | Explanations façade only; multiple correlators remain | Medium |
| Hue/Nanoleaf/Tapo/Nuki live adapters | Capability matrix + discovery names; Fibaro deeper | Medium |
| `AiInferenceProvider.recommend` hermetic stubs | Real inference stays in `resolver_ai` transports | Low (documented) |
| Dual AI budget ledgers | Hybrid token usage vs app `ai_cost` | Medium |
| Vector RAG / online retraining | Intentionally off | N/A (policy) |
| Browser Playwright in default CI | Opt-in via `INFRAOPS_PLAYWRIGHT=1` | Medium for UI regressions |
| Live NUC / physical acceptance | Freeze + operator authorization required | Blocking for production |

## Hardware vs simulated

| Class | What this PR provides |
|-------|------------------------|
| Hermetic unit / CI | Primary acceptance for draft tip |
| Mock UI server / Playwright (opt-in) | UI contracts against fixtures |
| Live hardware | **Not performed** in this agent run — must be operator-authorized separately |

## Freeze / readiness

| Gate | State |
|------|-------|
| Draft PR | **Yes** — keep draft |
| Merge | **Blocked** until operator authorization |
| NUC deploy | **Blocked** |
| Physical writes | **Blocked** |
| Tip CI (current) | Green @ `50db0c7` (11/11) |
