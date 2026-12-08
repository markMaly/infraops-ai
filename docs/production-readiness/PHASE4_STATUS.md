# Phase IV status — Feature freeze / runtime stabilization

Audited baseline: `88c1e7638849801fa4ebfa2e1950d7fb30bf1c4b`  
Branch: `fix/bug-201-202-forward-quarantine`  
Feature freeze: **ACTIVE** until staging acceptance suite passes on CI.

| Task | Root cause | Implementation | Tests | Acceptance | Remaining |
|------|------------|----------------|-------|------------|-----------|
| PR4-AUD-001 QNAP SID | Fixture `abc123` vs invented 8–128 + truncation | Full SID `{1,256}`, no truncate; idle vs absolute expiry; nested redaction | `test_qnap_session`, `test_integration_adapters_security` | CI resolver | — |
| PR4-AUD-002 Staging readiness | `curl \| tee` hid curl failures; empty JSON aborted loop | Bounded curl timeouts, HTTP/JSON validation, deadline, inspect/logs | staging workflow | CI staging | Confirm on latest run |
| PR4-AUD-003 Runtime mocks | Staging agent patched stop/trusted DB/quarantine | Removed all runtime patches; mock guard in CI | smoke `mock_bypass=false` | Staging | — |
| PR4-AUD-004 Authority gaps | Bare int fence; missing enrollment True; flag-only evidence; read_only allowed | Ledger-bound fence; enrollment required; provenance evidence; read_only denied | `test_recovery_authority` | Staging/lab | Residual TOCTOU at device |
| PR4-AUD-005 Admission | Reserve persisted executable while denied | `pending_admission` → admit/deny; execute requires `admitted` | acceptance HTTP paths | Staging | — |
| PR4-AUD-006 Jira | Synthetic `STAGING-` tickets | WireMock + outbox + real HTTP adapter calls | wiremock mappings + agent jira worker | Staging | Rate-limit/ambiguity coverage |
| PR4-AUD-007 Recurrence | staging_incidents PK blocked generation | `resolver_cases` generations + close/reopen | acceptance I | Staging | Full Jira reopen proof |
| PR4-AUD-008 Heartbeats | One loop forged all workers healthy | Per-worker loops + stale detection + `/metrics` | `/ready` workers | Staging | Grafana scrape proof |
| PR4-AUD-009 Independent verify | Caller DNS bool / in-memory only | HTTP probe to lab app + durable `recovery_verification` | execute path | Staging | Stabilization window tuning |

## Classification corrections

- Phase III “Done / Staging” for the agent is **downgraded**: prior runtime mocked mandatory gates → not acceptance evidence.
- Lab rollback/multi-step remain **simulation/lab** until external lab resource acceptance completes.
- Extended stability remains **SKIPPED** until a real 72h soak completes.
- Production GO remains **NO-GO**.
