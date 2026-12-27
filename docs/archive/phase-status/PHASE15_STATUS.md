# Phase XV status — Final Recovery Integrity, Trusted Enrollment and Runtime Integration

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Audited HEAD (owner):** `a4981bba1d804e36f6c6eab08f473e891d2afd04`  
**Baseline tip at start of Phase XV work:** `d763db7641d5d2d604b160779ea42d0f31c707ec`  
**Feature freeze:** no merge · no deploy · no unaccepted physical ops  
**Release:** V2.37  

Historical test paths below reflect the audited baseline; the integrity suite is now `tests/test_software_recovery_integrity.py`.

## Baseline CI at Phase XIV tip (`d763db7`)

| Workflow | Conclusion | Notes |
|----------|------------|-------|
| Staging acceptance | success | |
| Release security audit | success | |
| M6.9 Stability | success | |
| Resolver tests (artifact + sandbox) | success | |
| Resolver tests (coverage gate) | failure | Phase XII safety-critical coverage step on tip; unit suite itself passed |

Pending workflows are not reported as success.

## Defects closed (PR15-AUD)

| ID | Fix |
|----|-----|
| PR15-AUD-001 | Independent verifier callable performs a fresh observation; transport state cannot establish verified recovery |
| PR15-AUD-002 | Fabricated `time.time()` fallback for missing observation timestamps removed; finite/positive/fresh/future/not-before checks |
| PR15-AUD-003 | `no_op` requires independent healthy observation; classified as already_healthy / spontaneous / confirmed_no_op / uncertain — never automatic repair |
| PR15-AUD-004 | Authoritative ledger transitions validated in one IMMEDIATE transaction |
| Trusted ledger storage | Explicit init + fence binding; missing-after-init refuses recreate; read paths are read-only |
| PR15-AUD-005 | Durable terminals for blocked / rejected / no-op / uncertain / failed / verified / rollback paths |
| Atomic reservation/fencing | Fence DB binding for ledger identity; fence revalidated at mutation boundary |
| PR15-AUD-006 | Synthetic `fence_token=index+1` rejected for mutation-capable multi-step plans |
| Crash reconciliation | `reconcile_incomplete` classifies unfinished plans; uncertain mutation not auto-replayed |
| Automatic rollback policy | `rollback_on_failure` only for confirmed failures with fresh pre-rollback observation; recovery mode keeps verified repairs applied |
| PR15-AUD-007 | Separate `release_commit_sha` (40) vs `artifact_sha256` (64) |
| PR15-AUD-008 | Revoked enrollment cannot reactivate via acceptance replay; immutable history |
| PR15-AUD-009 | Canonical contract digest includes ordered steps |
| Trusted acceptance | Provenance fields, stable file identity, bounded reads, non-finite rejection |
| PR15-AUD-010 | Runtime `require_execution_enrollment` + execute-path enrollment gate |
| Verified terminal admission | `finalize_execution` rejects `applied=True` alone for `verified_automatic_repair` |
| PR15-AUD-011 | Production-capable systemd/docker transports (argv only; isolated runners) |

## Explicitly not claimed

| Claim | Status |
|-------|--------|
| Implemented software | Yes — Phase XV modules + wiring |
| Independently verified software (unit/isolated) | Yes — `tests/test_phase15_recovery_integrity.py` |
| Generated runtime acceptance | Modules packed into v237 safety embed; tip CI must re-run |
| Production installation readiness | Commands preserved; **not deployed** |
| Operation enrollment (live NUC) | Default registries remain empty |
| Live hardware acceptance | **NO** |
| Full automatic recovery readiness | **NO-GO** until operator acceptance + enrollment |

## Decisions

| Gate | Decision |
|------|----------|
| Merge to main | **NO** |
| Production deploy | **NO** |
| Physical writes | **blocked / unaccepted** |
| PR #3 | remains open |
