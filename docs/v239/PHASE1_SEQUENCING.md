# V2.39 Phase 1 sequencing (Lane B)

**Branch:** `feature/jarvis-v239-autonomous-intelligence`  
**Base:** `origin/main` after PR #19 merge `762e8ad` (V2.38 tip `791a4f8`).  
**PR:** **#23 only** (draft). Do not merge #23. Do not duplicate PRs.

V2.38 auto-deploy (`scripts/auto_deploy.py`) fetches **only** `origin/main`, which now **is** V2.38. It **must not pick this branch**. Do **not** enable auto-deploy of V2.39. Keep this PR draft. Do not merge to `main`.

## Distinct from V2.38 Exact

| Item | This branch |
|------|-------------|
| pyproject | **2.38.0** (unchanged) |
| deploy/manifest `latest` | **2.38** (unchanged) |
| Exact image `sha256:f98a2ed9…` | **V2.38 only — not this release** |
| `upgrades/upgrade-infraops-v238.py` | **untouched** |
| Exact rebuild / NUC | **forbidden** |

CI on this PR is software on a stacked delta. A green job here is **not** Exact promotion and **not** a new image bind.

## Phase 1 start (this PR)

1. Land Library `docs/v239/*` in-tree.  
2. Architecture **contracts** for `runtime.py` decomposition (`resolver/architecture/runtime_decomposition.py`).  
3. **Thin slice stubs** under `resolver/runtime_slices/` that `bind()` to existing `resolver.runtime` symbols.  
4. Tests that the monolith is still the implementation (no dump-split).  
5. Honesty: **JI façades are not complete** (`JI_FUNCTIONAL_COUNT = 0`).

## Extract order (do not skip)

See `RUNTIME_SLICES`: ingest → worker_health → ai_transport → service_tick → network_tick → maintenance_tick → docker_tick → **tick_orchestrator last**.

Bodies move only in later sequenced PRs on this branch, one slice at a time, with generated-runtime tests before NUC-facing claims.

## Not in this PR

- JI-01…15 functional loops  
- Version bump to 2.39  
- Manifest / checksum / Exact rebind  
- Replacing `runtime.py` with a second 3k-line module  
- Merge to `main`  
- **BUG-V238-PROD-001** / **V2.38.1** parity/security remount remediation: continues on a new PR from `main` tip `7c6128d`. Do **not** cherry-pick into or from that work. Do **not** put V2.39 features on the V2.38.1 branch. Do **not** restack #23 onto mid-flight V2.38.1 commits without an explicit operator order. **A-V239-07** stays a V2.39 design note only.
