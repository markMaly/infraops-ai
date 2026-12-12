# Security audit (software continuation 2026-12-08)

## Findings addressed this continuation

| Finding | Severity | Disposition |
|---------|----------|-------------|
| DNS quarantine unlock without durable authority | High | Fixed via `dns_operator_release` + CLI gates (stop, quiescence, typed confirmation) |
| Unvalidated AI journal persistence | Medium | Fail-closed schema validation before insert |
| Replay of released DNS dispatch | High | Reserve refuses any historically used dispatch even after release |
| Orphan DNS ledger auto-clear | High | Intentionally refused (`not_releasable`) |

## Intentionally retained controls

- Emergency Stop fail-closed when unknown.
- `PRODUCTION_ROLLBACK_ADAPTERS={}` and `PRODUCTION_MULTI_STEP_PLANS={}`.
- MikroTik PoE/port production RPC stubs remain blocked.
- TEST_INJECT forbidden when deployment/env is production.
- No unrestricted remote shell / arbitrary RouterOS command endpoint.
- Credential material must not appear in soak metrics (existing redaction retained).

## Open security acceptance (external)

- Live TLS/path enrollment for production transports.
- Host-local fencing helpers on real NUC/DNS hosts.
- Malachov write authority (must stay disabled until enrolled).
- Signed release verification on production NUC auto-deploy path (do not merge RC to main without gate).
