# Phase XXV status — production runtime consolidation

Historical test names below are retained for the audited revision. Current acceptance suites: `tests/test_software_recovery_acceptance.py` and `tests/test_software_acceptance_guards.py`. Current integration suites: `tests/test_software_recovery_runtime_integration.py`, `tests/test_generated_recovery_claim_lifecycle.py` and `tests/test_isolated_recovery_authority.py`; the fixture is `tests/recovery_authority_fixtures.py`.

**Audited start HEAD:** `e31ad2292a68969a9f636b09df1be8a57fa028e8`  
**Software tip (implementation):** `14a51885e772bf82f62f192419bcafd6c74a4330`  
**CI-green tip:** `4e4e0d511babbaa327a62d8d24619d0220c78ddc` (**15/15**)  
**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3 only — no new PR)  
**Release:** V2.37  
**Updated:** 2026-12-10 12:05 CET (Europe/Bratislava)  
**Freeze:** no merge · no NUC deploy · no physical · `PRODUCTION_*` empty · no parallel Phase 25 engine

## Mandate → evidence

| Audit | Requirement | Fix | Classification | Tests |
|-------|-------------|-----|----------------|-------|
| PR25-AUD-001/002 | No synthetic authority seeding in production paths | `seed_claim_prerequisites` hard-denies; fixtures in `tests/phase25_test_fixtures.py` (INSERT-only, never REPLACE) | Unit + simulated protocol | `test_phase25_audits` |
| PR25-AUD-003 | Real DNS service recovery | `IsolatedDnsResponder.fail_service` / `restore_service`; multi-step mutates service, not answer fields | Simulated protocol / isolated DNS | aud003 + multi-step |
| PR25-AUD-004 | Actual Mode 1 inverse rollback | `HttpAppStartTransport.rollback` → HTTP `POST /rollback` | Simulated protocol / isolated HTTP | aud004 + Mode 1 tests |
| PR25-AUD-005 | Multi-step terminal claim persistence | `finalize_verified_claim` with independent verification evidence → `resolved` | Unit + simulated protocol | aud005 + generated-runtime lifecycle |
| PR25-AUD-006 | Authoritative Emergency Stop | `emergency_stop_blocks_mutations` + real `INFRAOPS_AGENT_STOP_DATABASE`; DI probe unit-only | Unit + mandatory acceptance | aud006; `real_clear_emergency_stop` |
| PR25-AUD-007 | Mandatory fence ownership | `authoritative_mode1_preflight` requires `expected_owner`; mismatch/absent deny | Unit | aud007 + fence bind tests |
| PR25-AUD-008 | Real OS process crash | Kill helper process after claim/mutation; duplicate claim blocked | OS-process acceptance (hermetic) | aud008 + replay regression |
| PR25-AUD-009 | Memory recommends, never authorizes | `authorize_mutation=False` always; engine remains sole authorizer | Unit | aud009 |
| PR25-AUD-010 | No mocked security in mandatory paths | Clear stop via trusted DB env; no `trusted_agent_database=True` / stop patch in happy paths | Mandatory acceptance | phase24/25 suites |

## Local verification (pre-push)

```text
INFRAOPS_DEPLOYMENT=test python3 -m unittest \
  tests.test_phase25_audits \
  tests.test_phase24_runtime_integration \
  tests.test_phase24_generated_runtime_lifecycle \
  tests.test_phase23_acceptance tests.test_phase23_coverage -q
→ OK (39 tests including Jira lifecycle)
PRODUCTION_* == {}
```

## Tip CI evidence (`4e4e0d511babbaa327a62d8d24619d0220c78ddc`)

| Gate | Result | Workflow run |
|------|--------|--------------|
| Resolver tests | PASS | `48530405412` |
| Security audit (source-security + dependency-audit) | PASS | `48530405458` |
| Staging acceptance | PASS | `48530405471` |
| M6.9 Stability (smoke + monitoring-rules) | PASS | `48530405372` |
| v237-generated-runtime-recovery | PASS | job `149096042711` (run `48530405412`) |
| v237-artifact-acceptance | PASS | job `149096042166` (run `48530405412`) |
| sandbox-integration | PASS | job `149096042869` (run `48530405412`) |

Overall: **15/15** checks completed without failures on tip `4e4e0d5`.

## Generated-runtime / Jira

| Surface | Status | Notes |
|---------|--------|-------|
| Mandatory CI `v237-generated-runtime-recovery` | Preserved | Phase XXI worker e2e still required |
| Isolated Jira create/resolve/reopen | Hermetic acceptance | `jira_lifecycle_against_isolated_service` + IsolatedJiraLifecycle |
| Live Jira SaaS | NO-GO | Not exercised |
| Live hardware | NO-GO | Physical adapters blocked |

## Coverage / CI targets

| Gate | Target | Notes |
|------|--------|-------|
| Global statement | ≥70% CI gate (mandate ≥85% climb) | Existing workflow `--fail-under=70` preserved; climb continues |
| Safety-critical enrollment/worker | ≥95% | Preserved |
| Phase XXIII surfaces | ≥85% | Preserved |
| Phase XXIV/XXV helpers | ≥70% module | `phase24_runtime_integration` + readiness |

## Remaining NO-GOs / blockers

1. Merge PR #3 to `main`
2. NUC deploy / live device mutation
3. Fill `PRODUCTION_ROLLBACK_ADAPTERS` / `PRODUCTION_MULTI_STEP_PLANS`
4. Live Technitium / MikroTik / QNAP / Malachov writes
5. Live Jira SaaS
6. Global statement coverage still below mandate 85% (CI gate remains 70% until climb completes)
7. Permanent Mode 3 as production — **rejected**; Mode 1 remains intended production mode

## Decision

**CONDITIONAL GO** for Phase XXV hermetic production-path hardening on CI-green tip `4e4e0d511babbaa327a62d8d24619d0220c78ddc` (15/15).  
**STOP** for human before merge / NUC deploy / physical / registry fill.
