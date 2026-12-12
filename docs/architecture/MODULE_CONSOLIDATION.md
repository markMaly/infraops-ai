# Module consolidation log (Phase XXXVI)

## Added

| Path | Role |
|------|------|
| `resolver/architecture/` | Clean-architecture façade (layers, lifecycle, catalog, freeze, AI, config) |
| `resolver/dns_transport.py` | Canonical re-export of phase23 DNS transport |
| `resolver/runtime_acceptance.py` | Canonical re-export of phase23 acceptance |
| `resolver/runtime_integration.py` | Canonical re-export of phase24 integration |
| `resolver/worker_adapters.py` | Canonical re-export of phase29 worker adapters |
| `resolver/technitium_recovery.py` | Canonical re-export of Technitium recovery |
| `scripts/architecture_boundaries.py` | CI boundary + freeze + lifecycle check |
| `pyproject.toml` | Ruff/mypy/coverage tool config |
| `tests/test_phase36_architecture.py` | Architecture / freeze / concurrency regression |
| `docs/architecture/ARCHITECTURE.md` | Architecture overview |
| `docs/production-readiness/PHASE36_STATUS.md` | Phase status |

## Retained (compatibility / audit)

Phase-named modules (`phase23_*`, `phase24_*`, `phase29_*`, `technitium_autonomous_recovery`) kept as implementation + compatibility surfaces. Historical `PHASE*_STATUS.md` retained for audit evidence.

## Removed

None in XXXVI (obsolete files deleted only after proven unused — not yet safe for large phase modules).

## Deferred splits (tech debt)

- `resolver/runtime.py` (~3.5k LOC)
- `resolver/software_rollback_contracts.py` (~2.6k LOC)
- Further extraction of `adapter_priority.py` / `phase24_runtime_integration.py`
