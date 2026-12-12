# InfraOps AI architecture (Phase XXXVI)

## Layers

| Layer | Responsibility | Primary locations |
|-------|----------------|-------------------|
| Domain | Incident lifecycle rules, safety policy, freeze | `resolver/architecture/*`, `operating_modes`, `root_cause`, `incident_*` |
| Application | Orchestration of recovery steps | `remediation_lifecycle`, `worker_adapters`, `technitium_recovery`, `execution_admission` |
| Device adapters | Capability discovery + fenced mutations | `production_device_adapters`, `production_adapter_runtime`, `architecture/device_catalog` |
| Persistence | Durable ledgers / reservations | `software_recovery_ledger`, `recovery_orchestration` |
| Configuration | Operator overlay + startup validation | `operator_config`, `architecture/config_startup` |
| Observability | Metrics / readiness | `readiness_observability` |
| API / presentation | Staging agent + UI overlays | `staging/`, operator config API |
| Tests | Hermetic regression | `tests/` |

Domain/application modules must not import HTTP frameworks or cloud SDKs listed in `FORBIDDEN_DOMAIN_IMPORTS`.

## Canonical module locations

| Short alias | Implementation |
|-------------|----------------|
| `resolver.dns_transport` | `infrastructure/transports/dns_peer.py` |
| `resolver.runtime_acceptance` | `application/acceptance/software_acceptance.py` |
| `resolver.runtime_integration` | `application/orchestration/runtime_integration.py` |
| `resolver.worker_adapters` | `application/workers/continuous_adapters.py` |
| `resolver.technitium_recovery` | `technitium_autonomous_recovery.py` (short alias) |

Phase-named production modules (`phase23_*`, `phase24_*`, `phase29_*`) have been **removed** from `resolver/`.

## Remediation lifecycle (15 steps)

See `resolver/architecture/remediation_lifecycle.py`. Safety gates include emergency stop, enrollment, admission fence, independent probe, Mode policy, durable SQLite. No parallel engine.

## Production freeze

Enforced by `architecture/production_freeze.py` and CI `scripts/architecture_boundaries.py`:

- No merge to main from this workstream
- No NUC deploy
- No physical device writes
- `PRODUCTION_*` registries empty
- Synthetic evidence ≠ production evidence

## AI seams

`architecture/ai_providers.py` defines local/cloud/null providers. Recommendations always require deterministic safety validation. Synthetic evidence cannot be treated as production.

V2.38 first wave (Hybrid AI Engine, Intelligent Discovery, Command Center, Infrastructure Assistant) is documented in `docs/architecture/v238-intelligent-infrastructure.md`.
