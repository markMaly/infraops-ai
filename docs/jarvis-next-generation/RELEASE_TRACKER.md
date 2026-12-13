# JARVIS Next Generation — Release Tracker

**Branch:** `feature/jarvis-next-generation`  
**Base:** `main` @ `65c1113` (includes merged V2.38 / PR #18)  
**Release PR:** draft [#19](https://github.com/markMaly/infraops-ai/pull/19) (single PR; do not merge without operator authorization)  
**AUD-RC-19 consolidator:** Project store `docs/pr19-aud-rc-remediation-report.md` — BUG-FR + AUD-RC + UX-FIX + UX-19 + JI SHA/evidence ledger  
**Identity:** source HEAD `1def006` (docs) · content pin `377bf65` · bind `9551a72` · live Exact `sha256:f98a2ed9…` / agent `b838674e…` / executor `8017fc96…`. **Not Exact:** CI rebuild `02dae700…`. **Superseded:** `9c57eb69` · `b9433d94` · `5347626e` · `0c319f78`.  
**Tip CI:** `7381255` / `1def006` — **21 success · 0 failed · 1 skipped** (`extended` ≠ pass). Do not claim 22/22 success.  
**72h soak:** **NOT** the M6.9 `extended` 3600s/75min job. Isolated NUC `192.168.7.25` · `DURATION=259200` · Exact `f98a2ed9…` only · **not started**.  
**PRs:** **Do not merge #19.** Extra [#21](https://github.com/markMaly/infraops-ai/pull/21) docs folded into #19 — **do not merge #21**. V2.39 is a **separate** PR.  
**Final:** **NO-GO** (RC-05 · live CF · 72h). No NUC soak / freeze lift. Tar evidence: GitHub prerelease `evidence-exact-f98a2ed9` (not a product release).
**AUD-RC software:** 01…18 landed (hermetic); 19 final gate feed `docs/pr19-final-architecture-aud-rc-gate.md` (store) — architecture **PASS**; production **NO-GO**  
**Prior verified tip:** green @ `689edc4` (12/12); earlier `e01527a` (11/11)  
**Checksum bind:** `deploy/release-checksums.json` must share content tip with `deploy/manifest.json` (`release_artifacts.py --write --update-manifest`)  
**Constraints:** no NUC deploy, no physical writes, no automatic production merge  
**Do not deploy current `main` V2.38** — known UX defects; corrected V2.38 is draft #19 only  
**Updated:** 2026-12-13 (Europe/Bratislava)  
**UX-19:** Grafana Incident Intelligence `partial` — Incident Center + honesty (`counts_trusted`) + `POST /grafana-webhook` + generated-runtime E2E (ingest PASS; verified recovery not proven); shared `ux19_ji_shared_v1`  
**UX-FIX:** 01…20 PIC shell + gallery matrix landed; **RC-05 REOPENED** (operator visual — harness ≠ pass). Glance index: `docs/ux/RC05_OPERATOR_ACCEPTANCE.md` (store screenshots + generated-app preview).  
**JI Engine:** AUD-R6-07 — JI-01…15 are **HTTP façades + advisory panels, none functional vs original DoD**. GET `/cascade-protection` no-target **fail-closed landed** (`7fd616e`). Still **not shipped** as original Intelligence Engine. **No soak.**  
**Architecture debt:** AUD-R6-08 — `runtime.py` **3820** LOC; TD-08 framework vs `deploy.py` journal; **not blocking**. See store `docs/pr19-aud-r6-08-architecture-debt.md`  
**RC checklist:** `docs/jarvis-next-generation/PRODUCTION_RC_CHECKLIST.md`  
**Capability audit:** `docs/jarvis-next-generation/CAPABILITY_AUDIT.md`  
**Acceptance:** `docs/jarvis-next-generation/ACCEPTANCE_EVIDENCE.md`  
**Release notes:** `docs/jarvis-next-generation/RELEASE_NOTES.md`

This is the **single in-repository release tracker** consolidating FR-01…FR-15 with BUG-FR / AUD-RC / UX-FIX / UX-19 / JI. Update on every meaningful commit; do not open additional PRs. Store AUD-RC-19 report is the cross-lane SHA ledger.

## Honest readiness (draft)

| Question | Answer |
|----------|--------|
| Draft PR ready for operator review? | **Yes** as draft — tip CI **21 success / 0 fail / 1 skipped** @ `209aa5c`; RC-05 REOPENED; Final **NO-GO** |
| Production merge ready? | **No** — keep draft; freeze; 72h soak + NUC + operator approval remain |
| NUC / physical ready? | **No** — unless user explicitly asks |
| Local regression (BUG-FR-001…027 + 028…) | suites present; FR-011 restored with PIC UX-FIX-11…19 |
| Verified green tip (historical) | `689edc4` — **not** current HEAD |
| Playwright in required CI | **Yes** — `ui-playwright-e2e` mandatory; PIC contracts `tests/test_pic_ux_fix_11_20_contracts.py` |
| Content tip recorded in release-checksums | Must equal shared content pin (AUD-RC-19 rebinds on drift) |
| Finite software residuals left? | **RC program open** — RC-05 operator visual; webhook verified-recovery; RC-08/09 soak/NUC |

## Complete vs residual (release-scoped)

### Complete for draft #19 (acceptance evidence attached)

| Epic | Complete means (this draft) | Status |
|------|-----------------------------|--------|
| FR-01 | Audit + migration inventory + contracts | `partial` → release-scoped **complete**; monolith residual |
| FR-02 | Command Center + live inventory overlay + status separation | `partial` → release-scoped **complete**; index duplication residual |
| FR-03 | Auth session + Connection wizard + Origin/port CSRF | `partial` → release-scoped **complete** |
| FR-04 | Incident explanation + request-local correlator façade | `partial` → release-scoped **complete**; deeper correlator unify residual |
| FR-05 | Telemetry-gated capacity predictions | `partial` → release-scoped **complete** |
| FR-06 | Inferred links + live discovery merge | `partial` → release-scoped **complete**; SNMP collectors residual |
| FR-07 | WAN policy briefing (no V10 overwrite) | `partial` → release-scoped **complete** |
| FR-08 | Twin briefing + `/digital-twin-brief` API + Topology card claims | `partial` → release-scoped **complete**; `full_twin_platform=false` honesty |
| FR-09 | Versioned KB + IMMEDIATE writers; no auto-retrain | `partial` → release-scoped **complete** |
| FR-10 | Capability matrix + observe-only UI | `partial` → release-scoped **complete**; live NUC **blocked** |
| FR-11 | Control-plane briefing | `partial` → release-scoped **complete**; `cluster_control_plane=not_configured` honesty |
| FR-12 | Daily briefing + assistant bridge (server evidence only) | `partial` → release-scoped **complete**; voice **blocked** |
| FR-13 | Hybrid bridge + IMMEDIATE budget reserve + UI status | `partial` → release-scoped **complete**; provider stubs residual |
| FR-14 | 2.38 align + freeze-true checksums + notes | `partial` → release-scoped **complete**; signing external |
| FR-15 | Tip CI + acceptance + mandatory Playwright job | `partial` → release-scoped **complete**; tip green @ `e01527a` |

### Residuals (not claimed production-complete)

#### Explicitly blocked (operator / product / freeze)

1. Live hardware / NUC acceptance / physical writes — **blocked** by freeze  
2. Hue/Nanoleaf/Tapo/Nuki/Netatmo/TV/HDHomeRun **live NUC bridge** — enrollment-gated HTTP observe landed; live acceptance **blocked**  
3. Voice / personal_* assistant surfaces — **blocked** until product scope reopens (FR-12)  
4. Production merge / signing tags — **blocked** pending operator authorization  

#### Software architecture landed / remaining operator-blocked

5. Flat resolver monolith — R1 twins + `episode_recurrence`; further string-surgery extraction ongoing (not re-deferred as “done”)  
6. `ui/index.html` ↔ `ux-overhaul.js` — **mitigated**: idempotent `build_ui.py` (R2); sibling owns visual acceptance gallery  
7. Incident correlators — **unified owner** via façade (`correlation_owner` / `unified=True`); legacy episode index read-only helper  
8. SNMP/ARP collectors — RC-01 real SNMPv3 USM + MikroTik REST/CLI + Zyxel reuse + hermetic isolated servers; TEST_INJECT production-rejected (RC-02); **live NUC fleet still blocked**  
9. Digital twin simulation + blast-radius — `simulate_target` wiring in `twin_brief`; continuous full-platform apply still off  
10. Control-plane self-healing planner — `control_plane_healing.py` (no auto-exec; restart-loop guard); cluster CP still `not_configured`  
11. Autonomous recovery verification — `recovery_verification.py` independent probe evidence  
12. Typed AI provider contracts — prompt-accepting transports (BUG-FR-021); recommend stubs remain honest  
13. Chrome/nav races — **mitigated** (R8)  
14. **UX-19 Unified Grafana Incident Intelligence** — `partial`: hooks + Incident Center + reconcile landed; mandatory hermetic acceptance green (`tests/test_ux19_acceptance_isolated_grafana.py`); JI-* share via `resolver/incident_evidence_pack.py` + `GET /incident-evidence-packs`; **UX-FIX-05** Grafana unavailable ≠ healthy zeros (`counts_trusted`); **UX-FIX-09** topology/briefing contract notes for PIC gallery; evidence in store `internal/ux19-*`; operator visual RC-05 still open; no NUC  
15. **JI Intelligence Engine (JI-01…15)** — **NOT original-DoD** (AUD-R6-07): façades + advisory panels only; **0 functional**. Do not claim learning/ML/RCA/cascade-protect/continuous-verify/personalized recs. GET `/cascade-protection` no-target fail-closed `incomplete_precheck` (AUD-R6 software). No merge/NUC/soak.  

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
| FR-01 | Architecture & clean code | `partial` | audit, migration framework, contracts | `test_migration_framework.py`, `test_resolver_settings_merge.py`, `test_episode_recurrence.py` | Monolith debt deferred; R1 twins landed |
| FR-02 | Complete JARVIS UI redesign | `partial` | `ux-overhaul.js` live overlay | Playwright E2E (CI required), mock discovery | Index duplication mitigated (R2) |
| FR-03 | Authentication & onboarding | `partial` | auth + Origin port-exact + Sec-Fetch-Site | auth + Playwright | Residual: deeper IdP polish only |
| FR-04 | Intelligent incident management | `partial` | explanations + correlator façade | facade + BUG-FR-012 + `safe_correlation_labels` | Heuristic episode index legacy (deferred) |
| FR-05 | Predictive monitoring | `partial` | `capacity_predictions` + Monitoring/Overview capacity cards | use-case + Playwright capacity freshness | R4 landed; live SNMP deferred |
| FR-06 | Dynamic infrastructure topology | `partial` | topology + discovery overlay | discovery + topology tests | SNMP/ARP collectors marked not_configured |
| FR-07 | Autonomous network optimization | `partial` | `wan_policy_brief.py` | `test_wan_policy_brief.py` | Intentional: no V10 overwrite |
| FR-08 | Infrastructure Digital Twin | `partial` | `digital_twin_brief.py` → snapshot | `test_digital_twin_brief.py`, BUG-FR-013 | `full_twin_platform=false` honesty |
| FR-09 | Continuous learning | `partial` | `knowledge_versioning.py` + sqlite_util | `test_knowledge_versioning.py` | Intentional: no online retrain (**policy**) |
| FR-10 | Smart Home Intelligence | `partial` | `hue_health` + `smarthome_http_observe` | `test_hue_health.py`, `test_smarthome_http_observe.py` | Enrollment-gated observe; NUC **blocked** |
| FR-11 | Self-healing control plane | `partial` | `control_plane_brief.py` | `test_control_plane_brief.py` | `cluster_control_plane=not_configured` |
| FR-12 | Personal AI assistant | `partial` | `daily_briefing.py`, bridge | assistant + BUG-FR-010 | Voice / personal_* **blocked** |
| FR-13 | Hybrid AI | `partial` | bridge, reserve_cloud_budget | hybrid + BUG-FR-014 | Provider recommend stubs mitigated (R5) |
| FR-14 | Release engineering | `partial` | preflight 2.38, checksums, notes | `test_phase39_release_engineering.py` | Signing = operator git tags (**blocked** to operator) |
| FR-15 | Quality & acceptance | `partial` | CI + Playwright job + evidence | BUG-FR-001…017 suites; `ui-playwright-e2e` | Tip green @ `e01527a` (11/11) |

## Bug ledger (software)

| ID | Severity | Status | Evidence |
|----|----------|--------|----------|
| BUG-FR-001…009 | P0/P1 | **fixed** | `tests/test_bug_fr_001_009_regression.py` |
| BUG-FR-010 | P0 | **fixed** | server-only assistant evidence; client demotion |
| BUG-FR-011 | P0 | **fixed** | index hero no longer maps `/health`→operational |
| BUG-FR-012 | P1 | **fixed** | request-local correlator + real labels |
| BUG-FR-013 | P1 | **fixed** | twin_brief → `digital_twin_snapshot` |
| BUG-FR-014 | P1 | **fixed** | `reserve_cloud_budget` BEGIN IMMEDIATE |
| BUG-FR-015 | P1 | **fixed** | Origin host:port exact; Sec-Fetch-Site fail-closed |
| BUG-FR-016 | P0 | **fixed** | fencing proof via `management_fencing.py` |
| BUG-FR-017 | P1 | **fixed** | `sqlite_util` busy_timeout + IMMEDIATE writers |
| BUG-FR-018 | P2 | **fixed** | circuit read under `RESOLVER_BACKEND_LOCK` |
| BUG-FR-019 | P2 | **fixed** | nav generation + `currentNavQuery()` snapshot |
| BUG-FR-020 | P2 | **fixed** | Stop button → Automations consistently |
| BUG-FR-021 | P0 | **fixed** | No TypeError zero-arg provider retry; typed prompt forwarding |
| BUG-FR-022 | P1 | **fixed** | Knowledge `version_id` PK lookup + deterministic pagination |
| BUG-FR-023 | P1 | **fixed** | Full/paginated entry read + checksum/count corruption detection |
| BUG-FR-024 | P0 | **fixed** | Atomic session validate+touch; failed touch denies |
| BUG-FR-025 | P0 | **fixed** | Atomic login admission+reservation before verify |
| BUG-FR-026 | P1 | **fixed** | `clear_login_failures(..., config=cfg)` propagation |
| BUG-FR-027 | P0 | **fixed** | Session DB/WAL/SHM fail-closed; no unrelated parent chmod |
| BUG-FR-028…035 | P0/P1 | **fixed** | RFC SNMPv3 / MikroTik HTTPS / inject honesty — `86fdc9d`/`1a6f28a`; embed `ada2794` |
| BUG-FR-036…039 | P1 | **fixed** | session reuse / Mbps / MikroTik 404 / NoSuch* — `77421a2` |
| BUG-FR-040…044 | P1 | **fixed** | ifHighSpeed=0 / catalog invent / RouterOS flatten / fleet worst-of — `139c17f` |
| BUG-FR-045…049 | P2 | **fixed** | bps heuristic / session_reused / deadline reset / hollow USM / invent persist — `0ed12d8` |
| BUG-FR-050/051 | P0 | **fixed** | gallery login-collapse + harness false-green — `18f2ceb` |
| BUG-FR-052…055 | P1 | **fixed** | capacity default OFF / Healthy honesty / WAN evidence / catalog_only — `139c17f` |
| BUG-FR-056 | P1 | **fixed** | gallery degraded/skeleton/offline honesty helpers (AUD-R6-03) |
| BUG-FR-057 | P2 | **residual** | login/chrome polish — not release-blocking |

## Definition of Done (release)

- [x] Exactly one feature release PR (this branch / draft #19)
- [ ] All 15 epics `done` or explicitly `blocked` with reason *(all `partial` release-scoped complete; blocked vs deferred residuals listed)*
- [ ] No duplicated implementations for the same responsibility *(known deferred debt documented)*
- [x] No known unresolved critical/high-severity defects on tip (BUG-FR-001…057 assigned; 057 residual P2 polish)
- [x] All required CI checks green on tip @ `e01527a`
- [x] Existing production behavior preserved (safety gates, empty PRODUCTION_* registries)
- [x] Feature-specific acceptance evidence attached
- [x] Live hardware verification clearly distinguished from simulated testing
- [x] Production deployment remains subject to operator authorization — **do not merge**
- [x] Playwright E2E is a **required** CI job (`ui-playwright-e2e`)

## Decision log
- 2026-12-13: AUD-R6 software (R6-03/05/06/08 + R6-07 GET honesty): BUG-FR-028…057 ledgered; gallery 056 fail-closed; CI pre-harness diagnostics preserve primary cause; installer vs `migration_framework` honesty (TD-08 residual); GET `/cascade-protection` no-target `incomplete_precheck`. Exact rebind required (flatten embed). **no merge/NUC**.
- 2026-12-13: Protocol audit P0/P1 — BUG-FR-034 replace proprietary encrypted-JSON UDP with pysnmp RFC SNMPv3 USM authPriv + Net-SNMP interop; BUG-FR-029/030 inject never live; BUG-FR-035 MikroTik HTTPS+cert+no redirects+path allowlist; BUG-FR-028/031/032/033 MTU≠speed, passphrase keys, port 161, numeric isolation. **Not prod-ready** while tip CI + RC-05 UI + NUC unverified; **no merge/NUC**.
- 2026-12-13: RC-01…04 landed @ `1a6f28a` — real SNMPv3/MikroTik/Zyxel collectors, production TEST_INJECT reject, lifecycle fail-gates, checksum bind to content tip; RC-05 UI gallery remains sibling `bc-eadd5282`; **no merge/NUC**; never deploy main V2.38.
- 2026-12-13: Operator priority: complete corrected V2.38 via draft #19 with full gates; **never deploy current main V2.38**; no quality reduction for schedule; no merge/NUC without explicit approval. Critical debt: v238 embed worker helpers + auth route hardening + Argon2 verify bound + rollback checksum gate + migration digests in release artifacts + PRODUCTION_RC_CHECKLIST.
- 2026-12-13: Audit round 2 (A/B/D): BUG-FR-021…027 fixed + regression suite; SNMP/ARP collectors + healing/recovery verification + twin simulation wiring; correlator owner unification; production artifact suite evidence (1 local skip for missing `/run/secrets` fixture — CI job executes it). UI gallery (C) owned by sibling. **no merge/NUC**.
- 2026-12-13: Tip CI green @ `e01527a` (11/11). Honesty/R1 follow-up verified; finite software FR residuals exhausted; draft ready for operator review; **no merge/NUC**.
- 2026-12-13: Tip CI green @ `647c0fc` (11/11). Prior content tip before honesty/R1; Netatmo/TV/HDHomeRun observe + safe_correlation_labels.
- 2026-12-13: Tip CI green @ `38fd608` (11/11). Extend observe to Netatmo/Samsung TV/HDHomeRun; `safe_correlation_labels` in façade; voice + NUC explicitly blocked; no merge.
- 2026-12-13: Tip CI green @ `7a3a813` (11/11). R6+ Nanoleaf/Tapo/Nuki enrollment-gated observe (`smarthome_http_observe`); NUC still blocked; no merge.
- 2026-12-13: Tip CI green @ `662ab1a` (11/11). R6+ Hue enrollment-gated observe (`hue_health`) + FR-06 SNMP/ARP honesty; UI acceptance PASS stands; no merge/NUC.
- 2026-12-13: Residual follow-up after tip green @ `e7edaeb`: R1 `resolver_settings_merge` twin; R3 lifecycle step 4 → `correlate_open_incidents`; R7 `patch_agent` brief-route contract; UI acceptance remains sibling fork.
- 2026-12-13: Tip CI green @ `e7edaeb` (11/11); checksum bind @ `540aba2`. Continue software residuals on draft #19 only; no merge/NUC.
- 2026-12-13: R6 follow-up — `collect_smart_home_observe_stub` wired for hue/nanoleaf/tapo/nuki (+ aliases); device_catalog UNVERIFIED rows; observed rows copy adapter_status; no live HTTP / NUC.
- 2026-12-13: Tip CI green @ `11d1a03` (11/11) after Playwright search rebind (`835d94a`) + chrome skip; UI/UX acceptance screenshots owned by sibling fork.
- 2026-12-13: Residual batch R1/R2/R3/R6/R7/R8 on draft #19 after tip green @ `015bd95` (incident_labels extract, build_ui idempotence, correlator entrypoint, smart-home observe_stub honesty, control-plane-brief route, nav dedupe).
- 2026-12-13: Tip CI green @ `015bd95` (11/11). Continue R1/R2/R3/R6/R7/R8 software residuals on draft #19 only; no merge/NUC.
- 2026-12-13: Tip CI red @ `7892d71` fixed (`1328d6a` provenance import strip; `c70b885` Playwright unhealthy hero). R4 capacity freshness UI + R5 hermetic recommend stub honesty landed on draft #19 only.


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
| 2026-12-13 | Override: stop passive CI-watch; actively fix BUG-FR-001…009 (verified) and BUG-FR-010…020; same PR #19 only. |
| 2026-12-13 | Playwright residual corrected: required CI job already enables `INFRAOPS_PLAYWRIGHT=1`. |
| 2026-12-13 | Tip CI red @ `7892d71` (tests + v237-artifact + Playwright); fixed in `1328d6a`/`c70b885`/`015bd95`; green @ `015bd95`. |
| 2026-12-13 | Tip CI green @ `e7edaeb` (11/11) after Playwright legacy-search guard (`11d1a03`) + FR-10 R6 observe stubs. |

## Commit plan (logical slices)

1. Tracker + FR-01 audit baseline + UI strict-mode boot fix  
2. FR-01 migration framework + archive obsolete phase status docs  
3. FR-02 dashboard / mobile / a11y completion slices  
4. FR-03…FR-13 capability gap fills (dependency order)  
5. FR-14 version/SHA + release notes + checksum bind  
6. FR-15 tip CI green + acceptance evidence  
7. FR-13…15 polish + honest complete/residual tracker refresh  
8. BUG-FR-010…020 audit fixes + regression suite + tracker evidence  
