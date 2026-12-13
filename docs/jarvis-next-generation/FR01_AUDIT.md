# FR-01 Repository Audit (JARVIS Next Generation)

**Audited baseline:** `main` @ `65c1113`  
**Branch:** `feature/jarvis-next-generation`  
**Date:** 2026-12-12 (Europe/Bratislava)

Full capability matrix (all epics): `docs/jarvis-next-generation/CAPABILITY_AUDIT.md`.

## Findings summary

| Area | Finding | Action |
|------|---------|--------|
| Layered architecture | Clean packages under `resolver/{domain,application,infrastructure,presentation,architecture}` exist; large legacy modules remain at `resolver/*.py` | Continue consolidation; do not fork a parallel engine |
| Architecture CI | `scripts/architecture_boundaries.py` enforces layer edges, forbidden domain imports, and removed phase-named modules | Keep; extend as dead aliases are removed |
| Upgrade sprawl | 19 versioned `upgrades/upgrade-infraops-v*.py` scripts | Introduce `upgrades/migration_framework.py` runner; keep scripts as ordered migrations |
| Phase documentation | 33 `PHASE*_STATUS.md` files under `docs/production-readiness/` | Archive under `docs/archive/phase-status/` with pointers from runbooks |
| Tracked `.pyc` | None tracked; `__pycache__` gitignored | Working-tree caches may exist locally — do not commit |
| Secrets | Staging grafana password is placeholder `staging-local-only-change-me`; no production secrets in git | Keep staging isolation; never embed plaintext admin passwords in UI |
| UI boot defect | Command Center pages assigned undeclared under `'use strict'` → empty nav (Playwright fail) | Fixed via function declarations |
| Duplication risk | Hybrid AI / discovery / assistant (V2.38) coexist with older AI provider seams | Route new work through hybrid engine + safety validation; avoid parallel stacks |
| Circular deps | Temporary cycle exceptions documented in architecture layers | Reduce exceptions only with tests |

## Deferred monolith splits (documented tech debt)

- `resolver/runtime.py`
- `resolver/software_rollback_contracts.py`
- Deeper `infrastructure/adapters/*` package splits

## Safety / compatibility

- Preserve Emergency Stop, enrollment, fencing, Mode policy, empty `PRODUCTION_*` registries
- Cloud-only-without-GPU remains first-class
- No NUC / physical writes on this branch
