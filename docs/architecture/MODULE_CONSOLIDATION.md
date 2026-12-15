# Module consolidation log (Phase XXXVI)

## Added / moved (Clean Architecture)

| Path | Role |
|------|------|
| `resolver/domain/contracts/` | Pure recovery contracts (no infra deps) |
| `resolver/domain/policies/` | Freeze policy |
| `resolver/application/ports/` | Recovery ports (DIP) |
| `resolver/application/acceptance/software_acceptance.py` | **Moved from** `phase23_acceptance.py` |
| `resolver/application/orchestration/runtime_integration.py` | **Moved from** `phase24_runtime_integration.py` |
| `resolver/application/workers/continuous_adapters.py` | **Moved from** `phase29_worker_adapters.py` |
| `resolver/infrastructure/transports/dns_peer.py` | **Moved from** `phase23_dns_transport.py` |
| `resolver/infrastructure/persistence/recovery_gateway.py` | Consolidated reservation gateway |
| `resolver/bootstrap/wiring.py` | Explicit DI wiring (no auto enroll) |
| `resolver/architecture/` | Lifecycle, catalog, freeze, AI seams |
| Short aliases | `dns_transport`, `runtime_acceptance`, `runtime_integration`, `worker_adapters`, `technitium_recovery` |

## Removed from production tree

| Former path | Status |
|-------------|--------|
| `resolver/phase23_acceptance.py` | Removed (moved) |
| `resolver/phase23_dns_transport.py` | Removed (moved) |
| `resolver/phase24_runtime_integration.py` | Removed (moved) |
| `resolver/phase29_worker_adapters.py` | Removed (moved) |

CI `architecture_boundaries.py` fails if these basenames reappear or are imported by production code.

## Retained for audit

Historical `PHASE*_STATUS.md` documents were archived to `docs/archive/phase-status/` (JARVIS Next Generation FR-01). Git history retains prior paths. Hermetic test fixture hostnames may still contain historical labels (not production modules).

## DNS reservation consolidation

| Path | Role |
|------|------|
| `recovery_orchestration.reserve_authoritative_dns_peer` | **Canonical** Technitium / dual-peer path (IMMEDIATE + flock) |
| `infrastructure/persistence/recovery_gateway.py` | Application-facing gateway over the canonical API |
| `dns_peer_protection.reserve` | **Legacy** single-slot table for `dns_service_recovery_candidate` only |

## Deferred splits (tech debt)

- `resolver/runtime.py` (~3820 LOC at V2.38 `1def006`) — **V2.39 M1 design only**: slice map + thin stubs in `resolver/runtime_slices/`; bodies not moved. See `docs/architecture/v239-runtime-decomposition.md`.
- `resolver/software_rollback_contracts.py` (~2.6k LOC)
- Deeper vendor adapter package splits under `infrastructure/adapters/*`
- Lazy-import remaining recovery hot-path cycles (`continuous_adapters` ↔ collectors)
