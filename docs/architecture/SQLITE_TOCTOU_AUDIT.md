# SQLite TOCTOU / concurrency audit (BUG-XXXVII-011)

Audited: 2026-12-12 Europe/Bratislava. Freeze: no physical mutations.

## Pattern

Authoritative mutation ledgers must combine:

1. `BEGIN IMMEDIATE` (writer reservation)
2. Compare-and-swap `UPDATE … WHERE state IN (…)`, `rowcount == 1`
3. Process `fcntl.flock` when multiple OS processes share the DB path

## Ledgers

| Ledger | IMMEDIATE | CAS | flock | Multiprocess test | Notes |
|--------|:---------:|:---:|:-----:|:-----------------:|-------|
| `recovery_reservations` (DNS peers) | yes | yes | yes | yes (thread + process) | `reserve_authoritative_dns_peer` |
| `recovery_execution_claims` | yes | yes | yes | yes (`test_execution_admission_and_lab_safety`) | flock added XXXVII |
| `platform_fences` | via claim tx | max-token check | via claim lock | covered by claim tests | Materialized from history |
| `resolver_cases` phase moves | yes | phase CAS | no | hermetic resume tests | Worker restart uses phase CAS |
| `jira_outbox` / delivery | yes | state CAS | no | hermetic | Delivery never auto-resends claimed/uncertain |
| `software_recovery` markers | yes | marker keys | no | phase21 crash tests | Fail-closed on persist errors |
| `resolver_heartbeat` | implicit conn | upsert | no | n/a | Observational only |

## Residual risks (accepted under freeze)

- `resolver_cases` / Jira outbox lack process flock; same-host multi-process writers are unsupported by design (single app owner).
- Cross-host DB sharing is unsupported; flock is same-filesystem only.
- Temporary architecture layer exceptions remain documented in `layers.py`.

## Verdict

P0 dual-claim races for DNS reservation and execution claims are covered. Broader single-owner ledgers remain IMMEDIATE+CAS without flock by design.
