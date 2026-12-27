# Phase XIV status — Mandatory Functional Closure

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Audited HEAD:** `1cefce7ba2722d90df49a6f4c9f07f671affc1d4`  
**Tip SHA (CI green 13/13):** `8b781735fef61b270194be4c142da4b6fec559a0`  
**Feature freeze:** no merge · no deploy · no unaccepted physical ops  
**Updated:** 2026-12-09 Europe/Bratislava

Historical test paths below reflect the audited baseline; the functional suite is now `tests/test_software_recovery_functional.py`.

## Baseline (audited)

- CI green on `1cefce7` (13/13) including mandatory artifact acceptance
- Enrollment lifecycle coverage was 100% of an **incomplete** validate-only API — fixed functionally this phase

## Tip CI

- **Tip:** `8b781735fef61b270194be4c142da4b6fec559a0`
- **Result:** all 13 checks completed without failures
- **tests:** https://github.com/markMaly/infraops-ai/actions/runs/48353132152/job/148478880951
- **v237-artifact-acceptance:** https://github.com/markMaly/infraops-ai/actions/runs/48353132152/job/148478881282
- Safety gates unchanged: enrollment+worker `--fail-under=95`; readiness+contracts `--fail-under=70`

## Functional defects closed

| Defect | Fix |
|--------|-----|
| Optional `durable_marker` callback | Mandatory `software_recovery_ledger` committed markers before mutate |
| `independent_verify is None → True` | Removed; missing verifier blocks; evidence schema required |
| Arbitrary fence strings | Authoritative `platform_fences` int tokens + active reservation |
| Boolean transport results | `TypedMutationResult` outcomes (confirmed_applied / uncertain / …) |
| Always rollback after apply | `mode=recovery` leaves verified repair applied; `rollback_exercise` separate |
| No pre-rollback revalidation | Current-state compare; concurrent change → reconciliation_required |
| Multi-step marker after step | Marker persisted **before** step_fn; healthy success = verified |
| Enrollment validate-only | Trusted artifact checks + durable enroll/suspend/revoke/revalidate store |
| Caller-provided contract hash | Computed digest authoritative; mismatch rejected |

## Explicitly not claimed

- Optional markers ≠ done (replaced)
- String fence tokens ≠ authoritative fencing
- Boolean callbacks ≠ typed transport results
- Missing verifier returning True ≠ independent verification
- `acceptance_valid_unenrolled` alone ≠ enrollment
- Coverage % ≠ functional completeness
- Production registries remain **empty** (`PRODUCTION_* == {}`)
- Live MikroTik / physical / NUC deploy **not** executed

## Remaining software / external gaps

| Gap | Notes |
|-----|-------|
| Live systemd/docker host helper SSH E2E | Isolated unit transports covered; NUC helper not exercised |
| Remaining vendor adapters | Stubs ≠ transports (see ADAPTER_MATRIX) |
| Full Jira recurrence live | Existing WireMock paths; not expanded this tip |
| Repo-wide coverage ≥85% | Global CI gate remains 70 |
| 72h soak | Procedure only |
| Operator NUC install | Commands prepared in runbooks; not run |

## Tests

- `tests/test_phase14_recovery_functional.py` — mandatory regressions against prior incomplete behavior
- Updated `test_software_rollback_contracts.py`, `test_enrollment_lifecycle.py`

## Decisions

| Gate | Decision |
|------|----------|
| Software recovery/rollback/enrollment functional closure | **CONDITIONAL GO** (tip `8b78173` CI green 13/13) |
| Automatic recovery Mode 1 in production | **NO_GO** until enrollment + operator acceptance |
| Merge / deploy / physical | **NO** |
