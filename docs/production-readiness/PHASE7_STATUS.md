# Phase VII status — transactional integrity and fault tolerance

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Audited baseline:** `e144ca693a2a7ab12bf4724ef5c6c282a9f44cfc`  
**Candidate SHA:** `200be68de5029fe7b5261654e7fe823fdc8a6442`  
**CI:** Resolver PASS `48237479615`; Security PASS `48237479798`; Staging PASS `48237479684`; M6.9 PASS `48237479689`  
**Production automatic recovery:** NO-GO  
**Production observe-only:** NO-GO  


## PR7 audit findings

| ID | Priority | Root cause | Status | Changed files | Tests |
|----|----------|------------|--------|---------------|-------|
| PR7-AUD-001 | P0 | Optional executor_id on finalize | Implemented | `execution_admission.py`, agent | finalize ownership tests |
| PR7-AUD-002 | P0 | Loose terminal/reservation/phase/fence params | Implemented | `OUTCOME_CONTRACTS` | outcome mismatch tests |
| PR7-AUD-003 | P0 | Fence release unbound to full identity | Implemented | exact fence CAS | finalize fence tests |
| PR7-AUD-004 | P0 | CREATE IF NOT EXISTS recreated empty ledger | Implemented | `recovery_target.init_storage` | missing ledger test |
| PR7-AUD-005 | P0 | Weak ledger integrity | Implemented | `_validate_integrity` | load-time checks |
| PR7-AUD-006 | P1 | No-op not persisted | Implemented | noop ledger insert | noop replay test |
| PR7-AUD-007 | P1 | `/identity` 200 with bad storage | Implemented | `/ready` + Compose health | readiness test |
| PR7-AUD-008 | P0 | Blind orphan quarantine | Implemented | startup instance + active owners | reconcile tests |
| PR7-AUD-009 | P0 | Learning/Jira after finalize TX | Implemented | finalize outbox in same TX | agent execute path |
| PR7-AUD-010 | P0 | Multi-step stop file only | Implemented | unified stop before mutation | lab stop patch |
| PR7-AUD-011 | P0 | False → CONFIRMED_NOT_APPLIED | Implemented | typed transport mutate() | transport contract |
| PR7-AUD-012 | P1 | Hardcoded before-state | Implemented | observed before-state + InvocationID binding | `test_observed_before_state_authority` |
| PR7-AUD-013 | P1 | Weak transport identity | Implemented | storage/identity validation | transport read |
| PR7-AUD-014 | P1 | SystemExit ≠ process kill | Implemented | OS process kill after checkpoint | `test_real_process_crash_matrix` |
| PR7-AUD-015–017 | P1 | Restore/Jira/runtime parity | Partial | Phase VI + continued | restore/Jira tests; container soak open |

## Distinctions tracked

- Ordered separate transactions ≠ atomic outbox (now same TX for learning/Jira pending rows).
- Permanent ledger that can be silently recreated ≠ durable replay protection (recreate blocked).
- SystemExit in a request thread ≠ process crash (`os._exit` + external kill still required for full H).
- HTTP 200 ≠ verified recovery (structured `healthy: bool` required).

## Hotfix after tip `9e4a0a7`

Staging acceptance failed because execute-time authority rejected observed before-state
(missing `InvocationID` contract keys) and management evidence source
`recovery_target_observe` was not allowlisted. Fixed in follow-up commit.

## Phase VII software verdict (candidate `200be68`)

| Decision | Result |
|----------|--------|
| Software release candidate | YES (feature-freeze tip; continue hardening) |
| Production observe-only | NO-GO |
| Production automatic recovery | NO-GO |
| 72-hour stability | NOT STARTED |
| Remaining software gaps | Full container-kill matrix soak; fuller Jira E2E; runtime call-path evidence; coverage climb |

## Decisions

Software RC continues on PR #3. Physical writes remain NO-GO. Extended 72h soak not started.
