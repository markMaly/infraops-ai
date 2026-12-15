<!-- In-tree copy of Library Phase 0 pack. Lane B stacked draft on PR #19.
Exact image sha256:f98a2ed9 is V2.38-only — this tree must not rebuild or rebind it.
JI-01…15 façades are NOT complete. -->

# JARVIS V2.39 — Test strategy (Phase 0)

**Rule:** no fake tests. A test that only asserts `JI-nn` in `features_extended`, HTTP 200-class, or route **strings** in `upgrade-infraops-v238.py` is **not** milestone acceptance.

Measured: **428** `tests/test_*.py`, **67401** test LOC, CI combined coverage **70%** (50386 stmts) on `1def006` — **on** `--fail-under=70`. `runtime.py` **54%**. Slot **12** owns this strategy.

---

## Layers

| Layer | Exists today | V2.39 use |
|-------|----------------|-----------|
| Hermetic unittest | 428 modules; JI suites present | **Extend with behavior**; demote label tests |
| Architecture CI | `architecture_boundaries.py` OK | Keep; ban new JI twins / dual budget / new cycles |
| Generated-agent | AUD-R2-03, JI flatten tests, Grafana E2E | **Mandatory** for every NUC-facing symbol |
| Playwright / PIC | Required CI job; RC-05 human is V2.38 | V2.39 UI contracts for new consumption only |
| Staging Compose | Non-root, limits | Prefer before any live claim |
| Security jobs | ZAP, Trivy, sec15 | Inherit; new routes on authenticated DAST allowlist if needed |
| Coverage | 70% global gate | Do not lower. Phase 7: raise `runtime.py` off 54% when extracted |
| Live NUC / 72h | **Not executed** | Not a V2.39 software requirement |

Skip-as-pass is forbidden (`extended` skipped ≠ pass remains the honesty rule).

---

## What existing JI tests actually prove

**Behavior (keep and extend)** — from AUD-R6-07, still the right set:

- JI-01 required sites + freshness; missing sites unknown not invented; stale telemetry  
- JI-12 cloud-down deterministic; no budget fork; Emergency Stop → `ok: false`  
- JI-15 Stop, conflicting plans, grafana-down, DNS peer, shallow enrolled graph, GET no-target **incomplete_precheck**  
- Failed probes + HTTP 200 → `http_200_insufficient` (when verification **ran**)  
- WAN `overwrites_multiwan_v10: false`

**Not DoD (demote in V2.39):**

- `assertIn("JI-nn", features_extended)`  
- Flatten tests that only check ID lists / route strings  
- Grafana E2E that accepts HTTP `{200,503,403,404}` and `authority != execute`  
- Independent engine suites (`test_rca_engine.py`, `test_capacity_prediction.py`, …) **unless** the JI surface is shown to **call** them

---

## Per-milestone behavior tests (minimum)

Each M-done requires **hermetic** tests on the **JI function or HTTP handler**, plus **generated-runtime** if the symbol is embedded.

| M | Must observe | Must not pass on |
|---|----------------|------------------|
| M1 | Required sites; invent-refuse; freshness fields populated from snapshots | Empty sites reported healthy |
| M2 | Write after verify → retrieve by id; secret-shaped input redacted | Snapshot panel alone |
| M3 | `feedback_*` called; Mode/enrollment/fencing unchanged; no auto-retrain | Static policy dict |
| M4 | RCA read returns engine fields (cause/layer), not only pack index | `structured.rca.feature == "JI-04"` |
| M5 | Forecasts from enrolled telemetry; empty when capacity off | Invented confidence |
| M6 | Brief consumed contract; V10 overwrite false | Route exists |
| M7 | Observe → history row → panel; no full-config write | Empty table advertised as clean |
| M8 | Hidden problem snapshot; Grafana-down not healthy | Fabricated observations |
| M9 | Ranked recs with `execution_authorization: false` | Enrolled facts listed as recs |
| M10 | `simulate_target` on JI; soft-degrade when twin missing | Brief without simulation claimed as blast-radius |
| M11 | Planner runs when enrolled; Stop sets `halted` | GET listing JI-11 with `diagnostic: null` as success |
| M12 | Real transport or explicit unavailable; cloud-down deterministic | Hermetic stub as prod success |
| M13 | Verify invoked without client skipping probes; HTTP 200 insufficient | Optional probe body omitted → “verified” |
| M14 | Homepage contract: nested unavailable **shown unavailable** | Stamp-as-ran |
| M15 | Planner cannot recommend recovery if precheck missing/blocked; GET no-target fail-closed **regressed** | `allowed: true` without analysis |

Mandatory labeled synthetics (already listed in the JI capability map — **implement as behavior**, not labels): Starlink failover advisory, DNS cascade, switch blast-radius, recurrence, failed recovery+rollback, Grafana down, cloud AI down, DB contention, worker restart mid-remediation, stale telemetry, unknown capabilities, conflicting plans, Emergency Stop during recovery.

---

## Generated runtime

Production is flattened `app.py`. Tests that import `resolver.application.use_cases.*` **do not** prove NUC.

V2.39: every new embed appears in:

1. `upgrade-infraops-v239.py` flatten list (new file; **not** v238 RC)  
2. A generated-runtime suite that execs the **flatten namespace** (pattern: `tests/test_ji_generated_runtime_acceptance.py`)  
3. Soft-degrade when symbol missing: `unavailable`, never invented `ok: true` success

---

## Architecture / debt guards

Keep `tests/test_architecture_debt_remediation.py`:

- Forbidden dead twins absent  
- No parallel JI-02…13 **module files**  
- Single budget DDL owner  
- Local `_call` on the four flatten façades until Phase 7 says otherwise  
- `runtime.py` still ≥3000 until extract **lands** — then **change the guard** in the same PR as the extract, with a new upper bound

Add: no new `TEMPORARY_CYCLE_EXCEPTIONS` without Architecture Owner note.

---

## Coverage policy

| Gate | Today | V2.39 |
|------|-------|--------|
| Global `--fail-under=70` | **70%** on `1def006` | **Do not lower.** New JI loops should not dump uncovered branches into `runtime.py` |
| `runtime.py` | **54%** | After extract, each extracted module inherits a stated floor (slot 12) — **not invented now** |
| Safety-critical 95/85 | Job exists | Keep; numbers not re-extracted from this log tail |

Do not add tests whose only job is to lift coverage without exercising a V2.39 loop.

---

## UI

- Playwright: contracts for homepage consuming JI-01/14 honestly; Preventive vs JI-09 labeling.  
- RC-05 human visual remains a **V2.38** operator gate unless slot 13 schedules chrome work.  
- Gallery mock must not be **safer** than live GET (V2.38 mock was fail-closed while live GET was allow-by-default — live is now fail-closed; keep them aligned).

---

## Forbidden

- Tests that skip on missing Net-SNMP / Grafana / NUC and then pass the milestone  
- “HTTP 200-class” as cascade/verify proof  
- Duplicate engine tests that never go through JI  
- Editing V2.38 RC tests to green a façade  
- Claiming 72h soak from unittest
