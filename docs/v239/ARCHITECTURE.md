<!-- In-tree copy of Library Phase 0 pack. Lane B stacked draft on PR #19.
Exact image sha256:f98a2ed9 is V2.38-only — this tree must not rebuild or rebind it.
JI-01…15 façades are NOT complete. -->

# JARVIS V2.39 — Architecture (Phase 0)

**Measured HEAD:** `1def006` on `feature/jarvis-next-generation` (read-only).  
**Does not authorize implementation.** Sibling branch later: `feature/jarvis-v239-autonomous-intelligence`.

Invariants already decided on V2.38 (reuse, do not re-argue): Incident Resolver is the **sole mutation authority**; Hybrid AI is **advisory**; discovery **invent-refuses**; twin `authority=none`; capacity is **not ML**; learning **does not** expand permissions; site-agent **observe-only**; Access JWT + non-root agent + privileged executor; generated flatten remains the NUC entry shape until a later ADR; **no** `jarvis_autonomous/` twin tree.

---

## Current shape (V2.38)

```text
Browser / CF Access JWT ──► non-root Agent (flattened app.py, euid 10001)
                              │  HTTP: UX-19, JI façades, discovery, hybrid, capacity
                              │  workers / ingest (Grafana webhook → AutoResolver)
                              │  authority=none on JI / twin / WAN / recs
                              ▼
                     SQLite ledgers
                              │
                     Unix propose.sock (admission + fencing + Emergency Stop)
                              ▼
                     Privileged Executor (systemd) ──► enrolled devices
                              ▲
Malachov site-agent ──HMAC observations──┘  write_authority=false
```

**Presentation package is empty of routes.** `resolver/presentation/api/` is `health.py` only (**4** Python files, **41** LOC including package inits). Real HTTP is **string-patched** by `upgrades/upgrade-infraops-v238.py` `patch_agent` into the flattened agent.

**JI today** is an **aggregation layer that often does not run the loop it names**:

| Surface | Module | What it actually does |
|---------|--------|------------------------|
| GET `/unified-infrastructure-context` | `unified_infrastructure_context.py` | Composes sites/discovery/catalog/packs. Homepage **does** use sites/freshness. Panels JI-02/03/07/08 attached; `features_extended` always lists them |
| GET `/daily-briefing` | `daily_briefing.py` | Overnight copy + optional nested panels. Homepage uses `answer` / overnight, **not** nested RCA/twin/recs as first-class |
| GET `/wan-policy-brief` | `wan_policy_brief.py` | Advisory WAN roles. Homepage **does not** fetch |
| GET `/hybrid-ai-optimization` | `hybrid_ai_optimization.py` | Fallback policy snapshot. Homepage **does not** fetch |
| GET/POST `/cascade-protection` | `cascade_protection.py` | Advisory precheck. GET no-target **fail-closed**. **No** `execution_admission` consumer |

Local `_call` copies exist on four façades **intentionally** (flatten strips `from resolver.`). Do not “DRY” them by package import until generated runtime can import packages (Phase 7 / later ADR).

### Import vs process (A-V239-07)

The generated agent is a **process**: HTTP listen + workers. Flatten / seed `app.py` historically starts `ThreadingHTTPServer` from the same module that holds tools. **Importing that module to reuse a function can start HTTP.**

V2.39 M1 already treats this as a contract: `resolver/runtime_slices/*` must not `import resolver.runtime` (flatten globals). Future extracts must stay **import-safe** — listen only from a dedicated agent entry, never from a CLI or systemd `ExecStart` that imports the agent.

**BUG-V238-PROD-001** / **V2.38.1 P0 hotfix** (dedicated branch from `main`): production systemd / backup CLI / import-binds-HTTP fix lives there. **Not this PR.** Do not cherry-pick the hotfix into #23. Do not put V2.39 features on the V2.38.1 branch. **A-V239-07** on this tree is the **design note only**.

---

## Target shape (V2.39 — same control plane)

No new process. No second orchestrator. No second incident DB. No second AI budget.

```text
UI (Command Center) ──► presentation/api  (grow; new V2.39 routes register here
                              │            AND in v239 flatten embed — dual until Phase 7)
                              ▼
                    application/use_cases  ←── JI is this layer, but each use-case
                              │                 MUST invoke the named engine loop
                              ├─ domain policies (Mode, freeze, enrollment, stop)
                              ├─ Hybrid AI (single hybrid_ai_token_usage)
                              ├─ Discovery / Twin / Capacity / KB / memory
                              └─ Resolver admission (only mutation)
                                        │
                                        ▼
                                   Executor
```

```mermaid
flowchart LR
  UI[Command Center] --> PRES[presentation/api]
  PRES --> UC[JI use-cases]
  UC --> DOM[domain policies]
  UC --> HY[hybrid_ai_engine]
  UC --> DIS[discovery twin capacity KB memory]
  UC --> VER[recovery_verification]
  UC --> CAS[cascade_protection_precheck]
  CAS --> RES[execution_admission]
  VER --> RES
  RES --> EX[executor]
  DIS --> AD[adapters observe]
  SA[site-agent HMAC] --> PRES
  HY -.->|authority none| RES
```

**Cascade in V2.39:** `cascade_protection_precheck` becomes a **required input** to recovery *recommendation* (planner / briefing / assistant). Optional later: Resolver admission **refuses** plans that skipped precheck. That is still **not** AI execution authority. It is a **missing gate**, not a new executor.

**Learning in V2.39:** after **independent verify** (M13), write strategy outcomes through existing `record_successful_strategy` / `record_failed_strategy` **from a production caller** (today: **no** caller under `resolver/` besides tests and the module itself). JI-03 must call `continuous_learning.feedback_*` for audit flags — not a static dict.

---

## Package evolution (inside `resolver/`)

Measured at `1def006`: **247** flat `resolver/*.py` + **86** package modules = **333**. Layers: domain 15/467 LOC, application 30/7317, infrastructure 25/343, presentation 4/41, architecture 9/1322, bootstrap 2/67.

Keep evolving **in tree**:

```text
resolver/
  domain/           policies, contracts, verification, topology
  application/
    use_cases/      JI-01…15 stay HERE — extend, do not add ji_02_memory.py twins
    orchestration/  runtime_integration (extract ticks FROM runtime.py into here)
    workers/ ports/ acceptance/
  infrastructure/   persistence, transports, adapters
  presentation/api/ new V2.39 route handlers (plus flatten embed until package runtime)
  architecture/     freeze, lifecycle, catalog, AI seams
  bootstrap/        DI
  runtime.py        shrink by move+alias (Phase 7); do not fork a second tick
ui/                 single Command Center; build_ui.py sole index↔overhaul sync
upgrades/           add upgrade-infraops-v239.py AFTER V2.38 merge; do not edit v238 RC
```

**Banned:** `ji_memory.py`, `ji_rca.py`, `parallel_intelligence.py`, second `hybrid_ai_token_usage` DDL, second correlator owner, `jarvis_autonomous/`. Debt suite already bans dead twins `recovery_schema.py` / `runtime_supervision.py` — keep.

---

## Generated runtime (production entry)

1. Operator runs versioned `upgrade-infraops-vNNN.py` against installed sources.  
2. `flatten_module` strips package imports; symbols must be **embedded**.  
3. `patch_agent` injects routes.  
4. Exact image carries flattened `app.py` (agent `b838674e…` on V2.38). `development_resolver_package: false`.  
5. `source/app.py` in git (**1623** LOC) is the **upgrade-chain seed**, not the Exact agent.

V2.39 rule (slot 10): every NUC-facing new symbol is on an **embed checklist** + generated-runtime test. Package-green ≠ production-green.

---

## Runtime extract (Phase 7, not Phase 2)

`resolver/runtime.py` = **3820** LOC, **117** functions, McCabe-ish **sum 1736**, **max 252** (`resolver_tick` L3191). Coverage on that file **54%** (CI tests job @ `1def006`).

Extract order (move+alias, behavior-identical):

1. Ingest / Grafana-adjacent tick helpers already owned by UX-19 + `grafana_incident_hooks`  
2. Worker health / `resolver_service_tick`  
3. `resolver_ai` transport glue (keep globals bridge)  
4. Network/maintenance/docker ticks  

Do **not** extract admission/fencing into a new authority. `execution_admission.py` (**1321** LOC) stays the gate. AUD-RC-06 orphan-escalation behavior in admission is **out of V2.39 product scope** unless Security Owner reopens it.

---

## Cycles (measured)

`scripts/architecture_boundaries.py` @ `1def006`: **ARCHITECTURE_BOUNDARY_OK**. Graph: **333** modules, **2267** edges, **0** parse errors, **0** missing targets, **0** wildcards.

SCCs size ≥ 2:

| Cluster | Excepted? | Touches clean packages? |
|---------|-----------|-------------------------|
| `adapter_priority` · `production_adapter_runtime` · `runtime_integration` · `continuous_adapters` · `technitium_autonomous_recovery` · `technitium_recovery` | **Yes** (`TEMPORARY_CYCLE_EXCEPTIONS`) | Yes |
| `dns_operator_release` · `dns_recovery_acceptance` | No | No (legacy) |
| `candidate_recovery_coordination` · `dns_peer_protection` · `executor_guard` | No | No (legacy) |
| `continuous_inspection` · `mikrotik_poe_recovery` · `mikrotik_port_recovery` · `operator_config` · `remote_site_agent` · `worker_inputs` | No | No (legacy) |

V2.39: **no new cycles**. Phase 7: lazy-import the **excepted** cluster. Legacy SCCs: document + break only with tests; not a JI blocker.

---

## Data / migrations

- Additive SQLite only (`ensure_*` / `migrate_v239_*` pattern).  
- Memory/learning tables already exist in `operational_memory_advanced` / `continuous_learning` — **wire callers**, do not fork schemas.  
- TD-08: `deploy.py` pending marker remains the **live install journal**. Optional: record `execute_migration_plan` rows **in addition**, never instead. Dual-write design is slot 11, Phase 7.  
- Do **not** edit `upgrades/upgrade-infraops-v238.py` for V2.39 features.

---

## UI consumption (slot 13)

Homepage today fetches `/daily-briefing` + `/unified-infrastructure-context` (+ UX-19 brief + `/capacity-predictions`). It does **not** fetch cascade, hybrid-optimization, or wan-policy-brief.

V2.39: if a capability is **functional**, either the homepage/Incident Center **consumes it with honest empty states**, or the API is labeled **API-only** in the capability matrix — never a silent badge of `features_extended`. Nested panels that are `unavailable` must **not** appear as ran.

`scripts/build_ui.py` remains the only `index.html` ↔ `ux-overhaul.js` sync.

---

## Decision log (Phase 0)

| ID | Decision |
|----|----------|
| A-V239-01 | JI stays in `application/use_cases`; extend façades; no parallel JI modules |
| A-V239-02 | Resolver remains sole mutation path; cascade/recs may **block recommendation** and later **block admission of plans that skipped precheck** |
| A-V239-03 | Generated flatten remains production shape for V2.39 |
| A-V239-04 | `runtime.py` extract is Phase 7, after JI generated-runtime tests |
| A-V239-05 | One V2.39 PR from post-merge V2.38 baseline; branch name `feature/jarvis-v239-autonomous-intelligence` |
| A-V239-06 | Do not implement on PR #19 |
| A-V239-07 | Agent HTTP is process-entry only; imports must not listen (**design note on #23 only**). Production fix: V2.38.1 P0 hotfix branch from `main` — no cherry-pick either way |
