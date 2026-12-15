# V2.39 runtime decomposition (M1 design)

**Implementation remains** `resolver/runtime.py` (~3820 LOC at V2.38 freeze; this branch is rebased on `origin/main` `762e8ad`).

This document is the **contract**, not the extract. Dump-splitting the monolith in one change is forbidden.

## Contracts

| Path | Role |
|------|------|
| `resolver/architecture/runtime_decomposition.py` | Slice map, Exact/JI honesty flags |
| `resolver/runtime_slices/<slice_id>.py` | Thin `bind()` aliases to `resolver.runtime` |
| `tests/test_v239_runtime_decomposition.py` | Monolith still owns `resolver_tick`; stubs stay tiny |

## Slice sequence

1. ingest (`resolver_ingest`)  
2. worker_health  
3. ai_transport (`resolver_ai`)  
4. service_tick  
5. network_tick  
6. maintenance_tick  
7. docker_tick  
8. tick_orchestrator (`resolver_tick`) — **last**

Admission, fencing, Emergency Stop, and Hybrid budget **stay** in their existing modules. Slices are not a second resolver.

## Lane

Work stays on draft **PR #23** (`feature/jarvis-v239-autonomous-intelligence`). Do not merge #23 to `main`. Auto-deploy tracks `origin/main` (V2.38 after #19). Do not enable auto-deploy of V2.39.

## Invariants

- No new Exact image; `sha256:f98a2ed9…` is V2.38.  
- pyproject stays `2.38.0` until an explicit V2.39 version PR.  
- JI-01…15 façades remain non-functional until their own milestones.  
- Flatten/generated agent still cannot `from resolver.` — do not make NUC depend on `runtime_slices` until a v239 upgrade embed exists (not this PR).  
- `tick_orchestrator` lists slices 1–7 in `depends_on`; bodies still live in `runtime.py`.  
- Importing the agent module must not start HTTP (A-V239-07 **design note**). V2.38.1 P0 hotfix / BUG-V238-PROD-001 production fix is a separate branch from `main` — no cherry-pick into #23.
