# Bug hunt remediation log (fix/f4-coverage-completion)

## Baseline
- Branch: `fix/f4-coverage-completion` (PR #2 open)
- Head before remediation: `31896ec` (CI green)
- Unrelated local changes preserved: `__pycache__` only

## Fixed defects

| Pri | Defect | Fix |
|-----|--------|-----|
| P0 | `resolver_reserve_target` fail-open when orchestration missing | Fail closed + escalate |
| P1 | Network auto hard-coded `management_verified=True` | Default false; require `INFRAOPS_MANAGEMENT_PATH_VERIFIED=1` |
| P1 | Ordinary fencing token weaker than forward | Re-check case phase/stop/auto_mode |
| P1 | Claim without repair_transaction on early `blocked` | `record_blocked_without_write` on service/docker/access/maintenance |
| P1 | Forward service `stop()` missing forward acceptance gates | Mirror docker forward checks |
| P1 | Legacy Alloy unbound `status=executed` success | Require `result.id == dispatch` |
| P1 | Jira multi-match reuse | Fail closed when `len(matches)>1` |
| P1 | Agent flatten missing `auto_policy`/`repair_transaction` + indented `from .` | Register deps; strip with `lstrip` |
| P2 | Cloud response missing status treated completed | Require explicit `completed` |
| P2 | Verify re-plan gated on `ensure_repair_plan in globals()` | Gate on bound `repair_plans` row |
| P2 | Duplicate recovery still selected | Block selection on `duplicate_recovery_requests` |
| P2 | Error-budget remaining semantics | Budget/consumed model |
| P2 | Empty InvocationID allowed | Require non-empty bounded identity |
| P2 | `production_execution_enabled` true when only compiled | Require any adapter `ready` |

## Remaining follow-ups
- Broader concurrency barrier tests for ordinary fencing CAS
- Live independent management-path probe beyond env gate
- F40/F43/F45–F50 depth (roadmap), not blocking this remediation batch
