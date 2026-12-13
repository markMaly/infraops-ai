# JARVIS Next Generation — Acceptance Evidence

> **Current Exact (PR #19):** source `7381255` · pin `377bf65` · bind `9551a72` · image `sha256:f98a2ed9…`. CI rebuild `02dae700…` **≠** Exact. Historical `e01527a` 11/11 below is **not** live. PR #3 `docs/production-readiness/FINAL_ACCEPTANCE*.md` **superseded**. Production **NO-GO**. Store handover: `pr19-iac-final-07-handover.md`.

**PR:** draft [#19](https://github.com/markMaly/infraops-ai/pull/19)  
**Branch:** `feature/jarvis-next-generation`  
**Tip verified green:** `e01527a` (11/11) — **historical**  
**Prior feature tip green:** `647c0fc` / `38fd608` / `7a3a813` (11/11)  
**Checksum content tip:** `e01527a`  
**Constraints:** draft only; no merge; no NUC; no physical writes

This document separates **release-scoped complete** work from **honest residuals**. Simulated/hermetic evidence is never equated with live hardware verification.

## Release-scoped complete (draft #19)

| Epic | Evidence | Notes |
|------|----------|-------|
| FR-01 | `FR01_AUDIT.md`, migration framework, API contracts tests | Audit + layered scaffolding; monolith residual documented |
| FR-02 | Command Center UX, live inventory overlay, Playwright contracts | Static catalog is fallback only; BUG-FR-011 status separation in production index |
| FR-03 | Session auth + guided Connection wizard | Interactive choose→credentials→test→capabilities; BUG-FR-015 Origin port-exact + Sec-Fetch-Site fail-closed |
| FR-04 | `incident_explanations` + request-local correlator façade | BUG-FR-012 real labels + cross-fingerprint clusters |
| FR-05 | `capacity_predictions` use case + telemetry gates | Empty/unavailable when disabled — never invented |
| FR-06 | Inferred-link labeling + live discovery/topology merge | Presence never fabricated |
| FR-07 | `wan_policy_brief` | Advisory; does not overwrite Multi-WAN V10 |
| FR-08 | `digital_twin_brief` → `digital_twin_snapshot` | BUG-FR-013 + `full_twin_platform=false` honesty |
| FR-09 | `knowledge_versioning` + `sqlite_util` IMMEDIATE writers | Verified outcomes only; `automatic_retraining=False`; BUG-FR-017 busy_timeout |
| BUG-FR-001…009 | `tests/test_bug_fr_001_009_regression.py` | Knowledge PK, strict verified flags, sanitized prompt, local-only no cloud, typed failures, stale capacity, unknown health, WAN policy authority, Bratislava overnight window, migration ledger |
| BUG-FR-010…020 | `tests/test_bug_fr_010_017_regression.py` + auth/UI fixes | Assistant client demotion; UI status; correlator; twin; budget reserve; Origin; fencing; SQLite; circuit lock; nav snapshot; Stop→Automations |
| Auth hardening | `tests/test_admin_browser_auth.py` | CSRF header mandatory; hashed session ids; SQLite rate limit; origin/port + Sec-Fetch-Site |
| FR-10 | `smart_home_capabilities` + Smart Home UI | Writes unsupported; Homebridge optional |
| FR-11 | `control_plane_brief` | Restart-loop prevention + `cluster_control_plane=not_configured` |
| FR-12 | `daily_briefing` + JARVIS overnight brief + assistant bridge | Server-only inventory/incidents on `/infrastructure-assistant` (BUG-FR-010) |
| FR-13 | `jarvis_ai_bridge`, `reserve_cloud_budget`, Hybrid UI | BUG-FR-014 IMMEDIATE reservation before cloud call |
| FR-14 | pyproject/`production.config`/preflight **2.38**, release artifacts freeze=true | Signing remains operator git tags |
| FR-15 | Unit regression suites + required Playwright CI job | `ui-playwright-e2e` sets `INFRAOPS_PLAYWRIGHT=1` (mandatory for tip green) |

## Residuals (explicit — not claimed done)

| Residual | Why it remains | Risk |
|----------|----------------|------|
| Live NUC / physical acceptance | Freeze + operator authorization — **blocked** | Blocking for production |
| Voice / personal_* assistant | Explicitly out of draft scope — **blocked** | N/A (product) |
| Smart-home live NUC adapters | Enrollment-gated hermetic observe (Hue…HDHomeRun); NUC **blocked** | Medium |
| Signing / production merge | Operator git tags + explicit merge authorization — **blocked** | Blocking for production |
| Flat `resolver/*.py` monolith + upgrade string-surgery | R1 twins landed (`incident_labels`, `multi_event_sequence`, `resolver_settings_merge`, `episode_recurrence`); further extraction **deferred** | Medium (debt) |
| `ui/index.html` vs `ux-overhaul.js` duplication | Mitigated by `scripts/build_ui.py`; legacy surfaces remain | Medium drift |
| Incident correlator unification beyond façade | Lifecycle step 4 → façade; heuristic episode index **deferred** | Medium (debt) |
| SNMP/ARP live fleet collectors | Discovery catalog marks `not_configured` (FR-06 honesty) | Medium (deferred) |
| Full twin platform / cluster CP | Honesty: `full_twin_platform=false`, `cluster_control_plane=not_configured` | Medium (deferred) |
| `AiInferenceProvider.recommend` hermetic stubs | Real inference stays in `resolver_ai` transports | Low (documented) |
| Vector RAG / online retraining | Intentionally off | N/A (policy) |

## Hardware vs simulated

| Class | What this PR provides |
|-------|------------------------|
| Hermetic unit / CI | Primary acceptance for draft tip |
| Mock UI server / Playwright (**required CI job**) | UI contracts against fixtures (`ui-playwright-e2e`) |
| Live hardware | **Not performed** in this agent run — must be operator-authorized separately |

## Freeze / readiness

| Gate | State |
|------|-------|
| Draft PR | **Yes** — keep draft |
| Merge | **Blocked** until operator authorization |
| NUC deploy | **Blocked** |
| Physical writes | **Blocked** |
| Tip CI (prior verified) | Green @ `015bd95` (11/11) — CI-fix + R4/R5 |
| Tip CI (search rebind / chrome) | Green @ `11d1a03` (11/11) |
| Tip CI (R6 observe stub collectors) | Green @ `e7edaeb` (11/11); checksum bind `540aba2` |
| Tip CI (UX acceptance + Playwright nav) | Green @ `662ab1a` (11/11); UI acceptance PASS |
| Tip CI (Hue observe + FR-06 honesty) | Green @ `7a3a813` (11/11) |
| Tip CI (Nanoleaf/Tapo/Nuki observe) | Green @ `38fd608` (11/11) |
| Tip CI (Netatmo/TV/HDHomeRun + labels; NUC dedupe) | Green @ `647c0fc` (11/11) |
| Tip CI (FR-08/11 honesty + R1 episode_recurrence) | Green @ `e01527a` (11/11) |
| Finite software FR residuals | Exhausted for draft #19 — remaining are blocked or deferred debt |
