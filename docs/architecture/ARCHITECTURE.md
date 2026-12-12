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

## Canonical vs legacy modules

| Legacy (compatibility) | Canonical |
|------------------------|-----------|
| `phase23_dns_transport` | `dns_transport` |
| `phase23_acceptance` | `runtime_acceptance` |
| `phase24_runtime_integration` | `runtime_integration` |
| `phase29_worker_adapters` | `worker_adapters` |
| `technitium_autonomous_recovery` | `technitium_recovery` |

Legacy modules remain for CI coverage gates and historical imports. New code uses canonical names.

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
