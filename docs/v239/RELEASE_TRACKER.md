<!-- In-tree copy of Library Phase 0 pack. Lane B stacked draft on PR #19.
Exact image sha256:f98a2ed9 is V2.38-only — this tree must not rebuild or rebind it.
JI-01…15 façades are NOT complete. -->

# JARVIS V2.39 — Release tracker (Phase 0)

**Product:** Autonomous Intelligence (real JI-01…15) + architecture evolution  
**Future branch:** `feature/jarvis-v239-autonomous-intelligence` — **do not create** until PR [#19](https://github.com/markMaly/infraops-ai/pull/19) merges  
**Baseline to branch from:** approved V2.38 `main` (today: measure SHA `1def006`; Exact pin `377bf65`)  
**Status:** `in_progress` — Phase 0 landed in-tree; Phase 1 M1 design stubs  
**Updated:** 2026-12-13 Europe/Bratislava (Lane B)

This tracker is **Library-only**. It does not replace in-repo `docs/jarvis-next-generation/RELEASE_TRACKER.md` (that file is V2.38 / PR #19). Do not edit V2.38 RC files to “start” V2.39.

---

## Gates

| Gate | State |
|------|--------|
| Phase 0 docs | **landed in-tree** (`docs/v239/`) |
| Operator approval of pack | Lane B **authorized stacked draft** |
| V2.38 PR #19 merge | **open** · Final **NO-GO** |
| V2.39 git branch / PR | **draft stacked on #19** — do not merge |
| NUC / freeze lift / live CF | **forbidden** from this tracker |

---

## Ownership slots (roles)

People: **unassigned** (FIX-93). Use slot numbers in commits/PRs later.

| Slot | Role |
|------|------|
| 1 | Design Writer |
| 2 | Architecture Owner |
| 3 | Intelligence Engine Owner |
| 4 | Resolver / Admission Owner |
| 5 | Hybrid AI Owner |
| 6 | Knowledge / Learning Owner |
| 7 | Discovery / Topology / Twin Owner |
| 8 | Verification / Cascade Owner |
| 9 | Security Owner |
| 10 | Generated Runtime Owner |
| 11 | Migration / Install Owner |
| 12 | Quality / Tests Owner |
| 13 | Command Center / UX Owner |

---

## Phase status

| Phase | Status | Lead slots |
|-------|--------|------------|
| 0 Design | **landed in-tree** (Library copy) | 1 |
| 1 Honesty + contracts | `in_progress` — M1 runtime decomposition **design** | 2, 3, 12 |
| 2 Context + briefing (M1, M14) | `queued` | 3, 7, 13 |
| 3 Memory + learning (M2, M3) | `queued` | 6, 4 |
| 4 RCA + diag + verify (M4, M11, M13) | `queued` | 4, 8 |
| 5 Predictive + drift + twin (M5, M7, M8, M10) | `queued` | 7 |
| 6 Cascade + hybrid + WAN + recs (M6, M9, M12, M15) | `queued` | 5, 8, 3 |
| 7 Extract + TD-08 + close | `queued` | 2, 10, 11, 12 |

---

## Milestone dependency graph

```mermaid
flowchart TB
  P1[Phase 1 contracts]
  P1 --> M1
  M1 --> M2
  M1 --> M4
  M1 --> M5
  M1 --> M6
  M1 --> M7
  M1 --> M8
  M1 --> M10
  M1 --> M14
  M2 --> M3
  M13 --> M3
  M10 --> M15
  M13 --> M15
  M4 --> M11
  M5 --> M9
  M6 --> M9
  M15 --> M3
  M12 --> M4
  M14 --> CLOSE[Phase 7 close]
  M15 --> CLOSE
  M12 --> CLOSE
```

M12 does not **block** M4 code-wise (RCA engines exist) but Hybrid fallback must stay deterministic whenever RCA/assistant calls AI — treat as a **soft dep**.

---

## M1–M15

Legend: Pri P0/P1/P2 · Status `queued` until implementation is authorized.

### M1 — JI-01 Unified infrastructure context

| | |
|--|--|
| **Pri** | P0 |
| **Phase** | 2 |
| **Depends** | Phase 1 |
| **Slots** | 3, 7, 13 |
| **Reuse** | `unified_infrastructure_context`, site_architecture, discovery, catalog, Malachov, UX-19 packs |
| **Accept** | Required sites; invent-refuse; freshness; homepage honest |
| **Not** | New inventory DB |

### M2 — JI-02 Operational memory

| | |
|--|--|
| **Pri** | P0 |
| **Phase** | 3 |
| **Depends** | M1 |
| **Slots** | 6, 3 |
| **Reuse** | `operational_memory_advanced` (`record_*_strategy` exists, **no production caller**) |
| **Accept** | Write after verify; retrieve; secret-free |
| **Not** | Vector RAG |

### M3 — JI-03 Learning from recovery

| | |
|--|--|
| **Pri** | P0 |
| **Phase** | 3 |
| **Depends** | M2, M13 (verified only), M15 (do not learn from blocked cascade) |
| **Slots** | 6, 4, 9 |
| **Reuse** | `continuous_learning.feedback_*` (`automatic_retraining=False`) |
| **Accept** | Outcomes recorded; permissions frozen; copy true |
| **Not** | Online retrain; Mode/fence expansion |

### M4 — JI-04 Root-cause analysis

| | |
|--|--|
| **Pri** | P0 |
| **Phase** | 4 |
| **Depends** | M1; Hybrid fallback (M12 invariant) |
| **Slots** | 3, 4 |
| **Reuse** | `incident_correlation_facade`, `rca_engine`, `root_cause` — **one owner** |
| **Accept** | UI RCA read is causal, not an index |
| **Not** | Second correlator |

### M5 — JI-05 Predictive maintenance

| | |
|--|--|
| **Pri** | P1 |
| **Phase** | 5 |
| **Depends** | M1 |
| **Slots** | 7, 13 |
| **Reuse** | `capacity_prediction`, `predictive_prevention` |
| **Accept** | Evidence-gated; no ML; homepage aligned |
| **Not** | Parallel predictive engine |

### M6 — JI-06 Multi-WAN advisory

| | |
|--|--|
| **Pri** | P2 |
| **Phase** | 6 |
| **Depends** | M1 |
| **Slots** | 7, 13 |
| **Reuse** | `wan_policy_brief`, multiwan engines |
| **Accept** | Consumed advisory; V10 never overwritten |
| **Not** | Autonomous failover apply |

### M7 — JI-07 Config drift

| | |
|--|--|
| **Pri** | P2 |
| **Phase** | 5 |
| **Depends** | M1 |
| **Slots** | 7 |
| **Reuse** | `config_drift` |
| **Accept** | Property-level advisory from observe |
| **Not** | Full-config restore as JI |

### M8 — JI-08 Anomalies / hidden problems

| | |
|--|--|
| **Pri** | P2 |
| **Phase** | 5 |
| **Depends** | M1 |
| **Slots** | 7, 8 |
| **Reuse** | `hidden_problem_detection` |
| **Accept** | JI surface runs/reads hunter; Grafana-down honesty |
| **Not** | Fabricated findings |

### M9 — JI-09 Personalized recommendations

| | |
|--|--|
| **Pri** | P2 |
| **Phase** | 6 |
| **Depends** | M1, M5, M6 |
| **Slots** | 3, 13, 9 |
| **Reuse** | `personalized_awareness` |
| **Accept** | Ranked recs; `execution_authorization: false` |
| **Not** | Auto-execute; facts listed as recs |

### M10 — JI-10 Digital twin blast-radius

| | |
|--|--|
| **Pri** | P1 |
| **Phase** | 5 |
| **Depends** | M1 |
| **Slots** | 7, 8 |
| **Reuse** | `digital_twin`, `change_impact`, `twin_brief` |
| **Accept** | `simulate_target` on JI; soft-degrade |
| **Not** | Twin as production evidence |

### M11 — JI-11 Diagnostic planner

| | |
|--|--|
| **Pri** | P2 |
| **Phase** | 4 |
| **Depends** | M4; Stop invariant |
| **Slots** | 4, 8 |
| **Reuse** | `diagnostic_workflow_selection` |
| **Accept** | Planner when enrolled; Stop halt; honest GET |
| **Not** | GET advertising JI-11 when `diagnostic` is null |

### M12 — JI-12 Hybrid AI optimization

| | |
|--|--|
| **Pri** | P1 |
| **Phase** | 6 |
| **Depends** | Phase 1 (budget invariant) |
| **Slots** | 5, 9, 10 |
| **Reuse** | `hybrid_ai_engine`, JI-12 façade, `resolver_ai` transports |
| **Accept** | Real transports or explicit unavailable; cloud-down deterministic; one budget |
| **Not** | Second ledger; stub-as-prod |

### M12.1 — JI-12.1 Adaptive AI model management (AUD-R10-011)

| | |
|--|--|
| **Pri** | P1 |
| **Phase** | 6 |
| **Depends** | M12; digest-bound model registry; benchmark evidence |
| **Reuse** | `model_registry`, `hybrid_ai_engine`, existing provider transports and token ledger |
| **Accept** | Explicit provider discovery; lifecycle/audit history; capability selection; deterministic fallback; hot snapshot; no budget fork |
| **Not** | Automatic downloads, unverified promotion, mutation authority, or a parallel registry |

### M13 — JI-13 Continuous verification

| | |
|--|--|
| **Pri** | P0 |
| **Phase** | 4 |
| **Depends** | verify engine (exists); pairs with M15 |
| **Slots** | 8, 4 |
| **Reuse** | `recovery_verification`, independent_evidence |
| **Accept** | Invoked on recovery; HTTP 200 insufficient |
| **Not** | Optional probes as skip hatch |

### M14 — JI-14 Structured daily briefing

| | |
|--|--|
| **Pri** | P1 |
| **Phase** | 2 |
| **Depends** | M1; Phase 1 stamps |
| **Slots** | 3, 13 |
| **Reuse** | `homepage_daily_brief` ≠ UX-19 `/homepage-incident-brief` |
| **Accept** | Nested truth rendered or omitted honestly |
| **Not** | Stamp-as-ran |

### M15 — JI-15 Cascade protection

| | |
|--|--|
| **Pri** | P0 |
| **Phase** | 6 |
| **Depends** | M10, M13; GET fail-closed **already landed** |
| **Slots** | 8, 4, 13 |
| **Reuse** | `cascade_protection_precheck`, `change_impact` |
| **Accept** | Precheck **required** before recovery recommendation; optional admission reject if skipped; GET no-target still fail-closed |
| **Not** | New executor; restore allow-by-default |

---

## Cross-cutting work (not a JI ID)

| Work | Pri | Phase | Slots | Notes |
|------|-----|-------|-------|-------|
| Conditional `features_extended` | P0 | 1 | 3, 12 | Honesty |
| No competing modules | P0 | 1 | 2 | Debt suite |
| Embed checklist + v239 upgrade script | P0 | 1→7 | 10 | **New** upgrade file; never patch v238 RC |
| `runtime.py` extract wave 1 | P1 | 7 | 2, 10 | After JI generated-runtime tests |
| TEMPORARY cycle lazy-import | P2 | 7 | 2 | Excepted 6-module SCC |
| TD-08 dual journal | P2 | 7 | 11 | Pending marker remains live |
| BUG-FR-057 polish | P2 | optional | 13 | Not Intelligence DoD |

---

## Decision log

| When (CET) | Decision |
|------------|----------|
| 2026-12-13 ~19:57 | Operator: V2.39 is sibling branch `feature/jarvis-v239-autonomous-intelligence`; no git until #19 merges |
| 2026-12-13 ~20:05 | Phase 0 pack written from measured `1def006`; 0/15 JI functional |

---

## In-repo later (after merge)

When the V2.39 PR exists, add a **new** `docs/jarvis-v239/RELEASE_TRACKER.md` (or equivalent) **copied from this Library file** — do not overwrite V2.38 `docs/jarvis-next-generation/RELEASE_TRACKER.md` except to point at the successor.
