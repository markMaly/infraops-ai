# Phase VI status — transactional safety and crash recovery

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Audited baseline:** `981b6152df2939db682ebd1d64f1bc7519a3b696`  
**Updated:** 2026-12-08  
**Production automatic recovery:** NO-GO  
**Production observe-only:** NO-GO until green CI + staging A–J external evidence on final SHA

Historical test paths below reflect the audited baseline. The execution safety suite is now `tests/test_execution_admission_and_lab_safety.py`.

## PR6 audit findings

| ID | Priority | Root cause | Status | Changed files | Regression tests | Remaining |
|----|----------|------------|--------|---------------|------------------|-----------|
| PR6-AUD-001 | P0 | Claim used requested generation without current MAX(generation) binding | Implemented | `resolver/execution_admission.py` | `tests/test_phase6_execution_safety.py` | Multi-process OS fork soak |
| PR6-AUD-002 | P0 | Schema init before trust boundary | Implemented | `resolver/execution_admission.py` | relative/missing DB tests | Hardlink on Windows CI N/A |
| PR6-AUD-003 | P0 | Transport exception treated as writes=0 | Implemented | `resolver/lab_multi_step.py` | uncertain mutation tests | All production transports parity |
| PR6-AUD-004 | P0 | Reconciliation required simulated interrupt | Implemented | `lab_multi_step.py`, agent startup | crash running+executing tests | Container kill Scenario H |
| PR6-AUD-005 | P0 | Display history (50) used as replay ledger | Implemented | `staging/recovery_target.py` | permanent replay after prune | Other ledgers audit |
| PR6-AUD-006 | P0 | Identity mismatch reset state | Implemented | `staging/recovery_target.py` | identity mismatch fail-closed | Explicit re-enrollment API |
| PR6-AUD-007 | P1 | File state not crash-safe | Implemented (SQLite WAL+FULL sync) | `staging/recovery_target.py` | target unit tests | Kill-during-commit soak |
| PR6-AUD-008 | P0 | DNS verify only before executing marker | Implemented | `resolver/lab_multi_step.py` | final DNS recheck test | Broader dependency ops |
| PR6-AUD-009 | P1 | Scenario J reconnect-only | Implemented | `backup_restore.py` + target ledger | `test_restore_replay_protection` | Container restore soak |
| PR6-AUD-010 | P1 | Scenario H simulated interrupt | Implemented | real child process claim+exit | `test_process_crash_reconciliation` | Container kill matrix |
| PR6-AUD-011 | P1 | Jira recurrence incomplete | Implemented | search_or_create + WireMock scenarios | binding + acceptance I | Full request count assert |
| PR6-AUD-012 | P1 | Docs Phase IV SHA stale | In progress | this file + FINAL/MASTER | — | Fill CI run IDs |
| PR6-AUD-013 | P0 | Executor called transport.fail | Implemented | `staging/agent_entrypoint.py`, acceptance harness | acceptance induce-fail | Full compose A |
| PR6-AUD-014 | P0 | finalize_execution result ignored | Implemented | `staging/agent_entrypoint.py` | finalize executor mismatch | Lock contention soak |
| PR6-AUD-015 | P0 | Learning/Jira before finalize | Implemented | agent execute path | — | Single TX outbox merge |
| PR6-AUD-016 | P1 | Jira bound to MAX(generation) | Implemented | `enqueue_jira`/`jira_tick` | — | Orphan reclaim job |
| PR6-AUD-017 | P1 | Staging bridge not internal | Implemented + CI | compose `internal: true` + in-network readiness | staging acceptance PASS `48185519039` | Keep host ports localhost-only |

## Classification legend

| Label | Meaning |
|-------|---------|
| Implemented | Code present on branch |
| Integrated | Called from staging/production entrypath |
| Simulated | Lab interrupt flag / in-process only |
| Unit tested | pytest hermetic |
| External staging tested | Compose acceptance against running services |
| Physical hardware verified | Live device drill |
| Production accepted / enabled | Explicit operator GO |

## Current measured evidence

| Item | Value |
|------|-------|
| Initial audited SHA | `981b6152df2939db682ebd1d64f1bc7519a3b696` |
| Final candidate SHA | `a62e3339222ee105ff7997479ac2669efc526404` |
| New commits (post-981b615) | `0de65d2`…`a62e333` |
| Local Phase VI safety tests | 20 passed in latest targeted suite |
| Resolver tests CI | PASS run `48188963855` |
| Release security audit CI | PASS run `48188963757` |
| Staging acceptance CI | PASS run `48188963746` (internal network) |
| M6.9 Stability | PASS run `48188963682` |
| Extended 72h stability | NOT STARTED (command pending after A–J external matrix) |
| Statement/branch coverage | Not re-measured this session (prior baseline ~73.7% / ~70%) |
| Production automatic recovery | NO-GO |
| Production observe-only | NO-GO |

## Decision

P0 software items AUD-001–008 and 013–016 are implemented and covered by green CI on `b412354`, including staging under `internal: true`.  
Remaining software gaps: AUD-009 fuller restore-vs-live-ledger soak, AUD-010 real process/container kill matrix, AUD-011 full Jira recurrence E2E assertions, coverage climb to 85%.  
Production physical writes remain **NO-GO**.
