<!-- In-tree copy of Library Phase 0 pack. Lane B stacked draft on PR #19.
Exact image sha256:f98a2ed9 is V2.38-only — this tree must not rebuild or rebind it.
JI-01…15 façades are NOT complete. -->

> **Lane B (operator):** branch `feature/jarvis-v239-autonomous-intelligence` from `1def006` is authorized as a **draft stacked on PR #19**. Phase 0 “no git until merge” is superseded for this sibling only. First code: M1 runtime decomposition **design** (contracts + stubs). See `PHASE1_SEQUENCING.md`.

# JARVIS V2.39 — Roadmap (Phase 0)

**Timezone:** Europe/Bratislava · **2026-12-13 ~20:05 CET**  
**Stance:** **Analysis / design only.** No git branch, no GitHub PR, no push, no V2.38 RC edits.  
**Future sibling branch (do not create until PR #19 merges):** `feature/jarvis-v239-autonomous-intelligence`  
**One later PR:** after an **approved V2.38 baseline** is on `main`. Not a fork of #19 while it is open.

| Field | Value |
|-------|--------|
| Measured checkout | PR [#19](https://github.com/markMaly/infraops-ai/pull/19) `feature/jarvis-next-generation` @ `1def006ef864c289c96ab48f648a47b228b2b762` (**read-only**) |
| Software content pin (V2.38 Exact payload) | `377bf65d4831955ccf560361fea3374192c7c133` |
| Source / CI-green ancestor | `209aa5c1b3b1dfb0a71c9fc190ac833b498a1117` — **21 success · 0 failed · 1 skipped** (`extended` ≠ pass) |
| Exact image (V2.38, not this release) | `sha256:f98a2ed9…` / agent `b838674e…` / executor `8017fc96…` |
| pyproject | **2.38.0** (this pack does not bump it) |
| V2.38 Final | **NO-GO** — RC-05 · live CF enroll · 72h soak. This pack does **not** change that. |

This pack is the **V2.39 Phase 0** design set. It does **not** reopen V2.38 software freeze, Exact rebind, NUC, merge, or façade-landing notes as “done Intelligence Engine.”

### Pack

| Doc | Path |
|-----|------|
| This roadmap | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/v239/ROADMAP.md` |
| Architecture | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/v239/ARCHITECTURE.md` |
| Measured debt | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/v239/TECHNICAL_DEBT_BASELINE.md` |
| JI-01…15 matrix | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/v239/CAPABILITY_MATRIX.md` |
| Threat model deltas | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/v239/SECURITY_THREAT_MODEL.md` |
| Tests | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/v239/TEST_STRATEGY.md` |
| DoD | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/v239/ACCEPTANCE_CRITERIA.md` |
| Release / M1–M15 | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/v239/RELEASE_TRACKER.md` |

Prior autonomous-platform assessment (not this pack; do not treat as V2.39 DoD): `docs/jarvis-autonomous-platform-phase0.md` and siblings. V2.38 truth: `docs/pr19-v238-final-acceptance.md`, `docs/pr19-aud-r6-07-intelligence-engine.md`, `docs/pr19-aud-r6-08-architecture-debt.md`, `docs/pr19-iac-final-04-residuals.md`.

---

## Vision

**V2.39 ships real JI-01…15 capabilities, not façades.**

AUD-R6-07 on PR #19: **0 of 15** meet original **functional** DoD. What exists: five HTTP façades (JI-01, 06, 12, 14, 15) + ten advisory panels (JI-02…05, 07…11, 13) that stamp `feature: JI-nn` / `features_extended`. Underlying FR/F engines may exist independently. That is **not** Intelligence Engine acceptance.

V2.39 reuses those engines and routes. It **wires operational loops**, **proves behavior on the JI surface**, and **forbids competing modules**. AI / twin / WAN / recs remain `authority: none` unless Resolver admission admits a mutation. Cascade **protection** means the planner **cannot recommend recovery** without a completed precheck — not a second executor.

### Non-negotiables

| Rule | Meaning |
|------|---------|
| No V2.38 RC edits | Frozen Exact / checksum / `upgrade-infraops-v238.py` / gallery bind stay on #19 |
| No git until #19 merges | No `feature/jarvis-v239-autonomous-intelligence` branch or PR yet |
| No competing implementations | One correlator owner, one budget ledger, one Resolver admission, one inventory projection |
| No façades-as-done | `features_extended` listing an ID ≠ the capability ran |
| No fake tests | Behavior on the JI surface or a gated engine **the JI surface actually invokes** |
| No merge / NUC / freeze lift from this pack | Operator-only later |
| No ML invention | JI-05 stays evidence-gated threshold/history until a later ADR |
| No Multi-WAN V10 overwrite | JI-06 advisory only |
| Learning never expands permissions | JI-03 writes outcomes; fencing / Mode / enrollment unchanged |

---

## What V2.38 already did (do not repeat)

| Item | V2.38 status | V2.39 action |
|------|----------------|--------------|
| HTTP façades + panels JI-01…15 | Landed (not functional DoD) | **Wire loops**; keep routes; do not fork parallel JI modules |
| GET `/cascade-protection` no-target | **Fail-closed** `incomplete_precheck` | **Keep.** Do not re-open allow-by-default. Make POST/planner **consume** the precheck |
| BUG-FR-001…056 | Fixed | Regression only |
| BUG-FR-057 login/chrome polish | P2 residual | Optional P2 after Intelligence DoD; not a substitute for JI |
| TD-08 installer vs `migration_ledger` | Honest split; installer fail-closed | Design journal dual-write **without** replacing pending-marker |
| `runtime.py` 3820 LOC | Documented, not Crit/High | Extract **after** JI loops have generated-runtime tests (Phase 7) |
| Privilege isolation, Access SSO software, invent-refuse, dual-budget ban, dead-twin bans | Landed | **Invariants** |
| PIC / UX-19 Incident Center | Separate | Consume JI APIs; do not rebuild chrome as JI |

---

## Phases 0–7

Implementation starts **only** after V2.38 merge + operator approval of this pack. Until then Phase 0 is the only authorized work.

| Phase | Name | Outcome | M stones | Slots (lead) |
|-------|------|---------|----------|----------------|
| **0** | Design & measured baseline | This pack. No code. | — | 1 Design Writer |
| **1** | Honesty + contracts | Conditional `features_extended`; capability contract; embed checklist; no competing modules | Cross-cut | 2 Architecture, 12 Quality |
| **2** | Context & briefing as operator truth | JI-01 / JI-14 **functional** on homepage-consumed paths | M1, M14 | 3 Intelligence, 13 Command Center |
| **3** | Memory & learning loop | Recovery → secret-free memory → retrieve; never expand perms | M2, M3 | 6 Knowledge |
| **4** | RCA, diagnostics, verification | Unified RCA read; planner halt on Stop; verify ≠ HTTP 200, wired into recovery | M4, M11, M13 | 4 Resolver, 8 Verification |
| **5** | Predictive, drift, anomalies, twin | Evidence-gated forecasts; property-level drift; hidden problems; blast-radius sim on JI | M5, M7, M8, M10 | 7 Discovery/Twin |
| **6** | Cascade protection + hybrid/WAN/recs | Precheck **consumed** before recovery *recommendation*; hybrid real transports; WAN advisory; ranked recs never execute | M6, M9, M12, M15 | 5 Hybrid AI, 8 Verification |
| **7** | Architecture extract + TD-08 + close | `runtime.py` split wave 1 behind aliases; lazy-import cycle; optional ledger journal; generated-runtime parity; V2.39 accept | debt + close | 2 Architecture, 10 Generated Runtime, 11 Migration |

```mermaid
flowchart TB
  P0[Phase 0 design] --> GATE[V2.38 #19 merge + operator GO]
  GATE --> P1[Phase 1 honesty contracts]
  P1 --> P2[Phase 2 JI-01 JI-14]
  P2 --> P3[Phase 3 memory learning]
  P2 --> P4[Phase 4 RCA diag verify]
  P3 --> P4
  P4 --> P5[Phase 5 predictive drift twin]
  P4 --> P6[Phase 6 cascade hybrid WAN recs]
  P5 --> P6
  P6 --> P7[Phase 7 extract TD-08 close]
```

**Why extract is last:** production still **flattens** into `app.py` (ADR-009 in the earlier Phase 0 pack). Splitting `runtime.py` before JI generated-runtime tests is the highest Exact-break risk. Intelligence loops first; structure second.

---

## M1–M15 (map 1:1 to JI-01…15)

Full deps, priorities, acceptance: `RELEASE_TRACKER.md`. Summary:

| ID | Capability | Pri | Depends on | Phase |
|----|------------|-----|------------|-------|
| **M1** | Unified infrastructure context (live compose, never invent) | P0 | Phase 1 contracts | 2 |
| **M2** | Operational memory write/retrieve (secret-free) | P0 | M1 | 3 |
| **M3** | Learning from **verified** recovery; no perm expand | P0 | M2, M13 | 3 |
| **M4** | RCA for UI — causal read of engines, not an incident index | P0 | M1 | 4 |
| **M5** | Predictive maintenance advisory (not ML) | P1 | M1 | 5 |
| **M6** | Multi-WAN advisory; never overwrite V10 | P2 | M1 | 6 |
| **M7** | Config drift advisory (property-level) | P2 | M1 | 5 |
| **M8** | Anomalies / hidden problems; Grafana-down honesty | P2 | M1 | 5 |
| **M9** | Personalized **action** recs; never execution | P2 | M1, M5, M6 | 6 |
| **M10** | Twin blast-radius + soft-degrade on JI | P1 | M1 | 5 |
| **M11** | Diagnostic planner; Stop conflict | P2 | M4, Stop invariant | 4 |
| **M12** | Hybrid optimization; cloud-down deterministic; **real** transports | P1 | single budget invariant | 6 |
| **M13** | Continuous verification; HTTP 200 ≠ verified; **invoked** on recovery | P0 | M15 fail-closed | 4 |
| **M14** | Daily briefing that **renders** nested truth, not leftover panels | P1 | M1, honest stamps | 2 |
| **M15** | Cascade **protection** consumed before recovery recommendation | P0 | M10, M13 | 6 |

---

## Ownership slots 1–13 (roles, not people)

FIX-93 assigns humans **after** this pack exists. Do not invent names.

| Slot | Role | Owns |
|------|------|------|
| **1** | Design Writer | This pack; ADR deltas; no code |
| **2** | Architecture Owner | Layers, cycles, `runtime.py` extract, no competing modules |
| **3** | Intelligence Engine Owner | JI surface DoD; façades → functional |
| **4** | Resolver / Admission Owner | Sole mutation path; consume cascade/verify; never AI-execute |
| **5** | Hybrid AI Owner | Single budget; real transports; JI-12 |
| **6** | Knowledge / Learning Owner | JI-02/03; secret-free memory; no auto-retrain |
| **7** | Discovery / Topology / Twin Owner | JI-01/07/08/10; invent-refuse |
| **8** | Verification / Cascade Owner | JI-13/15; HTTP 200 honesty |
| **9** | Security Owner | Threat-model deltas; SSO/CSRF/stop inherit |
| **10** | Generated Runtime Owner | Flatten embed list; AUD-R2-03 class tests |
| **11** | Migration / Install Owner | TD-08 journal design; `deploy.py` pending marker remains live journal |
| **12** | Quality / Tests Owner | Behavior tests; coverage gates; no skip-as-pass |
| **13** | Command Center / UX Owner | Homepage consumes JI truth; BUG-FR-057 only if scheduled |

---

## Hard gate to implementation

1. PR #19 **merged** from operator-approved V2.38 baseline (or explicit operator waiver to branch from that SHA without calling it production).  
2. Operator approval of **this pack**.  
3. Create `feature/jarvis-v239-autonomous-intelligence` **from that baseline**, one PR.  
4. Phase 1 first. No NUC. No freeze lift implied by software green.

**Phase 0 acceptance:** eight docs present; measured numbers recorded; JI façades classified; no repo mutation.
