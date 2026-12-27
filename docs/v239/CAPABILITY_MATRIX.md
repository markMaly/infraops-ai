<!-- In-tree copy of Library Phase 0 pack. Lane B stacked draft on PR #19.
Exact image sha256:f98a2ed9 is V2.38-only — this tree must not rebuild or rebind it.
JI-01…15 façades are NOT complete. -->

# JARVIS V2.39 — Capability matrix (JI-01…15)

**Baseline SHA:** `1def006` (PR #19, read-only).  
**Classification authority for “today”:** AUD-R6-07 + IAC FINAL-04 residuals, re-checked on this SHA (GET cascade fail-closed **is** present; `features_extended` still unconditional).  
**V2.39 target:** every row **functional** on the JI surface — not a new façade.

### Legend

| Class | Meaning |
|-------|---------|
| **functional** | Original loop implemented **and** proven by **behavior** tests on the JI route/use-case (or an engine **that surface actually invokes**) |
| **API façade** | Dedicated route/use-case with real composition or fail-closed policy; wraps engines; **not** original DoD |
| **advisory panel** | Nested JSON / `feature` stamp; original loop not wired |
| **unsupported** | Missing on the JI surface |

**Today: 0 functional · 5 API façades · 10 advisory panels.**

---

## Today vs V2.39

| ID | Original capability | Today (V2.38) | Class today | V2.39 target | Milestone |
|----|---------------------|---------------|-------------|--------------|-----------|
| **JI-01** | Unified context: Bernolákovo+Malachov, provenance/freshness, never invent devices | `GET /unified-infrastructure-context` composes site/discovery/catalog/Malachov + UX-19 packs. Homepage uses sites / `device_count` / freshness. Missing sites stay unknown | **API façade** | **functional** — live compose remains invent-refuse; freshness is operator-visible; required sites enforced | M1 |
| **JI-02** | Long-term memory usable by assistant/RCA; secret-free | Panel `intelligence.memory` → snapshot. Engine exists env-gated. `record_successful_strategy` has **no** production caller under `resolver/` | **advisory panel** | **functional** — recovery (after verify) writes; assistant/RCA **retrieve**; secrets redacted | M2 |
| **JI-03** | Learn from recovery; never expand permissions | Static `learning_policy` on JI-01/JI-12. Does **not** call `continuous_learning.feedback_*`. Note “records outcomes only” is **false** | **advisory panel** | **functional** — `feedback_*` + outcome write; `automatic_retraining=false` preserved; copy matches behavior | M3 |
| **JI-04** | Root-cause analysis for UI | Panel `structured.rca` → slim incident fields. **Not** `rca_engine` / `/rca-review` | **advisory panel** | **functional** — unified RCA **read** via correlator façade + engines; still one owner | M4 |
| **JI-05** | Predictive maintenance / evidence-gated forecasts | Panel wraps `capacity_predictions_report` (threshold/history, **not ML**). Empty unless capacity env on. Homepage prefers `/capacity-predictions` | **advisory panel** | **functional** — JI-05 **is** the operator predictive advisory (or homepage is relabeled). No invented confidence. **No ML** in V2.39 | M5 |
| **JI-06** | Multi-WAN advisory; never overwrite V10 | `GET /wan-policy-brief`. `overwrites_multiwan_v10: false`. Homepage does not fetch | **API façade** | **functional** as **advisory** — homepage or Network page consumes it; V10 untouched | M6 |
| **JI-07** | Config drift advisory (property-level) | Panel `intelligence.config_drift` → backup-hash history if table exists | **advisory panel** | **functional** — observe→history→UI; no full-config overwrite | M7 |
| **JI-08** | Anomalies / hidden problems; Grafana-down honesty | Panel reads last `hidden_problem_snapshot`. Env-gated. Engine does not fabricate | **advisory panel** | **functional** — JI GET runs/reads hunter with Grafana-down ≠ healthy | M8 |
| **JI-09** | Personalized recommendations, never execution | Panel = enrolled **facts**, not ranked recs. Homepage “Preventive” is capacity, **not** this | **advisory panel** | **functional** — ranked recs from enrolled facts + capacity/WAN; `execution_authorization: false` | M9 |
| **JI-10** | Digital twin blast-radius; soft-degrade | Panel `structured.twin` → `twin_brief`. Briefing does **not** pass `simulate_target` | **advisory panel** | **functional** — simulate_target on JI; `full_twin_platform=false` until proven; soft-degrade | M10 |
| **JI-11** | Diagnostic planner; conflict with Emergency Stop | Nested on JI-15 **only** if POST supplies enrollment+incident. GET still **lists** JI-11 | **advisory panel** | **functional** — planner API; Stop halts; GET does not advertise a run that did not happen | M11 |
| **JI-12** | Hybrid AI optimization; cloud-down → deterministic; single budget | `GET /hybrid-ai-optimization`. Real fallback policy; stubs remain on `AiInferenceProvider.recommend` | **API façade** | **functional** — real transports through hybrid engine; no dual budget; stop → `ok: false` | M12 |
| **JI-12.1** | Adaptive AI model management; provider discovery, lifecycle, capability routing, fallback and hot registry snapshot | Existing `model_registry.py` plus `hybrid_ai_engine_snapshot.model_management`; operator registration/promotion remains digest- and benchmark-gated | **API façade / admin surface** | **functional** — one registry, capability selection falls back deterministically, provider discovery is read-only, token budget remains JI-12 authority | M12.1 |
| **JI-13** | Continuous verification; HTTP 200 ≠ verified | Nested on JI-15 only if caller supplies probes. GET does **not** run it. Engine fail-closed **when invoked** | **advisory panel** | **functional** — verify invoked on recovery path; HTTP 200 insufficient **proven on JI** | M13 |
| **JI-14** | Structured daily briefing for homepage | `GET /daily-briefing`. Homepage consumes `answer` / overnight; nested panels not first-class | **API façade** | **functional** — nested truth rendered or honestly omitted; no stamp-as-ran | M14 |
| **JI-15** | Cascading failure **protection** before recovery recommendation | GET/POST `/cascade-protection`. GET no-target **fail-closed**. **Not** consumed by admission/UI | **API façade (advisory)** | **functional protection** = planner **must** precheck; optional admission reject if skipped. Still `authority: none` | M15 |

---

## Façade list (today) — answer for operators

**All 15 are façades or panels. None are functional vs original DoD.**

| Kind | IDs |
|------|-----|
| **API façade** | JI-01, JI-06, JI-12, JI-14, JI-15 |
| **Advisory panel** | JI-02, JI-03, JI-04, JI-05, JI-07, JI-08, JI-09, JI-10, JI-11, JI-13 |
| **Functional** | *(empty)* |

Strongest shipped surfaces: JI-01 (homepage-honest compose), JI-12 (deterministic fallback policy), JI-15 POST fail-closed when a graph is supplied, JI-14 overnight copy. **None** of those are the original engine.

The model registry rejects request-supplied `discover` records: authenticated input is not provider observation. Inference eligibility requires both provider and model-specific discovery timestamps to be no more than seven days old and not in the future. Retired and quarantined model identities cannot be selected or returned to service through lifecycle transitions; quarantined identities may only remain quarantined or be retired. The selected model, provider and endpoint are rechecked immediately before local dispatch and before and after cloud reservation. A failed post-reservation check retains the reservation. This recheck is not atomic with the network dispatch, so concurrent revocation can still race with a request. Server-side discovery still requires a trustworthy observation adapter; automatic discovery is not yet wired. Existing discovery rows have no source provenance and may include records submitted before this restriction. They are not automatically invalidated by this change; do not rely on them for production authorization until a provenance-aware migration and independent re-observation are implemented.

Gemini transport uses the `x-goog-api-key` header and accepts only the exact official endpoint for the selected model. OpenAI and Anthropic cloud transports likewise require their exact official URLs; custom enterprise endpoints currently fail closed and need an explicit authorization design. Gemini model replacement fails closed when the configured endpoint still names another model. Runtime inference uses the redirect-rejecting default opener. Transport errors suppress underlying network and decoding exceptions in standard tracebacks; do not capture traceback locals or suppressed exception contexts, which may contain sensitive data. Retry-After metadata is restricted to bounded numeric seconds. OpenAI-compatible local requests separate untrusted evidence from a system instruction. Provider transports reject incomplete or tool-bearing responses; Anthropic, Gemini and Ollama require explicit normal completion markers, so older Ollama servers without `done_reason` fail closed. DNS rebinding protection, injected-opener security, and additional response validation remain incomplete.

Cloud secret-file configuration is provider-specific: `INFRAOPS_AI_CLOUD_OPENAI_SECRET_FILE`, `INFRAOPS_AI_CLOUD_ANTHROPIC_SECRET_FILE`, or `INFRAOPS_AI_CLOUD_GEMINI_SECRET_FILE`. The ambiguous legacy `INFRAOPS_AI_CLOUD_SECRET_FILE` is rejected; operators must remove it and configure the intended provider's file explicitly. Default paths remain `/run/secrets/openai`, `/run/secrets/anthropic`, and `/run/secrets/gemini`.

Provider response token counts are `None` when usage is absent, rather than fabricated zeroes. A successful cloud response with unknown usage leaves its existing reservation outstanding; malformed counts fail closed. Settlement serializes updates to the existing ledger, accepts identical repeated usage, and rejects conflicting usage. Within one resolver operation, cloud attempts are bounded to one and Hybrid rejection or ambiguity cannot fall through to legacy routing; only explicit engine unavailability permits that handoff. Cross-operation durable dispatch idempotency, durable reconciliation, and provider-guaranteed reservation bounds are not yet implemented and remain release blockers.

### Resolver suite skip interpretation

In Resolver workflow run `52117946270`, attempt 1, for PR head `3b0b47a0582154c1e848b6315e0b0acade9e8d35` (tested checkout was the PR merge commit), the unit and integration job reported 26 skips:

| Count | Reason | Required interpretation |
|-------|--------|-------------------------|
| 17 | Final release candidate Playwright tests require the browser opt-in. | The separate `ui-playwright-e2e` job runs them against a mock agent; check its actual exact-revision result. |
| 4 | Remount Playwright tests require the browser opt-in. | The separate `v2381-remount-playwright` job runs the generated remount suite; check its actual exact-revision result. |
| 2 | Candidate-sandbox probes require the deployment sandbox marker. | They are intended for `deploy.prepare()` discovery; host execution does not establish sandbox success. |
| 1 | Generated-runtime webhook E2E is gated to its dedicated job. | The `grafana-webhook-generated-runtime-e2e` job explicitly enables it; check its actual exact-revision result. |
| 1 | Hour-long soak requires explicit opt-in. | The `M6.9 Stability` extended job opts in and rejects a skip; check its actual exact-revision result. |
| 1 | The Lane B branch-only design gate did not apply to this branch. | This skip supplies no evidence for Lane B. |

These are reasons for skipping in that job, not proof that corresponding acceptance jobs succeeded. Missing, cancelled, or failed dedicated runs are not passing evidence. A newer revision or attempt requires its own CI evidence; this historical run failed and cannot authorize a release.

---

## Cross-cutting loops (what “functional” means)

### Operational learning (JI-02 / JI-03)

| Today | V2.39 |
|-------|--------|
| Static JSON flags; no JI write path | After **M13 verify**, call `record_*_strategy` from a **production** recovery finalizer; retrieve via JI-02 for assistant/RCA |
| `continuous_learning.feedback_*` unused by JI | JI-03 invokes them; `automatic_retraining` stays false |
| Tests assert `JI-02` in `features_extended` | Tests write then read a secret-free record; prove no fencing/Mode change |

### Predictions (JI-05)

Capacity engine is real **and separate**. V2.39 unifies operator predictive **advisory** on JI-05 **or** documents homepage `/capacity-predictions` as the capability and stops calling the empty panel “JI-05.” **Not ML.**

### RCA (JI-04)

Engines `rca_engine` / `root_cause` / façade exist. JI-04 today is an **index**. V2.39: one **read API** for UI that actually calls the correlator owner (`incident_correlation_facade`). No second brain.

### Cascade (JI-15)

GET no-target: `incomplete_precheck`, `allowed: false`, `recovery_recommendation: halt_cascade_sensitive_actions`, `execution_authorization: false` — **already landed; keep**.  
Gap: UI does not fetch; admission does not call `cascade_protection_precheck`. V2.39: **consume** it before recommending recovery. POST with shallow enrolled graph may still `allowed: true` **advisories** — never treat as execute.

### Verification (JI-13)

`verify_recovery_outcome` is fail-closed **when called**. V2.39 must call it from the recovery/JI path without the client supplying a complete probe map as a way to skip.

### Personalized recs (JI-09)

Facts ≠ recommendations. V2.39 ranks **non-executing** actions; homepage Preventive must not impersonate this unless it is this.

---

## Honesty defects still open (Phase 1)

| Defect | Status @ `1def006` | V2.39 |
|--------|---------------------|--------|
| GET cascade allow-by-default | **Fixed** | Do not regress |
| Unconditional `features_extended` | **Open** | Conditional: ID present only if panel ran or explicitly `unavailable` with `ran: false` |
| JI-03 “records outcomes only” | **Open** | Delete or implement |
| Label tests (`assertIn("JI-nn", features_extended)`) | **Open as DoD-false** | Demote; do not count as M-done |

---

## Explicitly not JI (do not duplicate)

Homepage/Incident Center chrome (PIC / UX-19), Grafana inbox, AutoResolver execution, Exact image bind, Multi-WAN V10 apply, cluster control plane, vector RAG, voice, remote write agent.

Reuse engines: `operational_memory_advanced`, `continuous_learning`, `capacity_prediction`, `hidden_problem_detection`, `config_drift`, `digital_twin` / `change_impact`, `diagnostic_workflow_selection`, `hybrid_ai_engine`, `recovery_verification`, `wan_policy_brief`, `site_architecture`. **Extend, don’t fork.**
