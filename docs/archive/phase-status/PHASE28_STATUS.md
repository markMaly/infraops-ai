# Phase XXVIII status — effective priority, topology evidence, zero-touch stop

Historical test names below are retained for the audited revision. Current suites include `tests/test_software_recovery_acceptance.py`, `tests/test_software_acceptance_guards.py`, `tests/test_software_recovery_runtime_integration.py`, `tests/test_isolated_recovery_authority.py` and `tests/test_recovery_verification_preflight.py`.

**Audited start HEAD:** `a287aa07328a8a515addc1fc46fdad5db8dde538` (preserve XXVII; branch tip was `0041371`)  
**Software tip:** `f6a89a1bbd83dfcf97e29d4d4a2f28189b8865e6` (implementation `c99f4f7`)  
**CI-green tip:** `f6a89a1bbd83dfcf97e29d4d4a2f28189b8865e6` (**15/15**)  
**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3 only)  
**Release:** V2.37  
**Updated:** 2026-12-10 20:49 CET (Europe/Bratislava)  
**Freeze:** no merge · no NUC · no physical · `PRODUCTION_*` empty · no parallel engine

## Mandate → evidence

| Audit | Requirement | Fix | Classification | Tests |
|-------|-------------|-----|----------------|-------|
| PR28-AUD-001 | P4-device→P5, P5-service→P6; exhaustive levels | `classify_topology_level` parent mapping | Unit | `test_phase28_audits` |
| PR28-AUD-002 | Trusted main router inventory/role; fake CCR≠P0 | `trusted_main_router` / inventory roles only | Unit | aud002 |
| PR28-AUD-003/004 | Scheduler via root-cause; no dual-sort; unknown upstream blocks | `schedule_by_topology_priority` + deps | Unit | aud003/004 |
| Effective priority | intrinsic vs effective + blockers + generation | `compute_effective_priority` / classify fields | Unit | aud003/004 |
| Topology evidence | no PRIORITY confidence bump; reject bad/FDB-direct; history; move recalc | `validate_topology_evidence`, `persist_topology_history`, `recalc_after_switch_move` | Unit | topology evidence |
| PR28-AUD-005 | Emergency stop tri-state; unknown blocks | `interpret_emergency_stop` / `probe_emergency_stop` | Unit | aud005 |
| PR28-AUD-006 | WAN contracts + fresh dual-path; no duplicate-as-two | `wan_mutation_guard` contract path | Unit | aud006 |
| PR28-AUD-007 | Technitium redundancy lock + healthy peer | `technitium_redundancy_guard` | Unit | aud007 |
| PR28-AUD-008 | Adapter inventory ≠ topology; secondary order; inherit tech | snapshot + `SERVICE_SECONDARY_ORDER` + `inherit_hosting_tech` | Unit | aud008 |
| PR28-AUD-009 | Zero-touch stages; exception-safe rollback; reject boolean success | `run_zero_touch_deploy_transaction` + `auto_deploy` | Unit | aud009 |
| Mode 1 worker | Continuous-worker schedule via topology | `continuous_worker_mode1_schedule` | Unit | mode1 schedule |

## Local verification

Historical command names below refer to the tested revision; the adapter priority and correlation suites are now `test_adapter_priority_inventory` and `test_upstream_recovery_correlation`.

```text
INFRAOPS_DEPLOYMENT=test python3 -m unittest \
  tests.test_phase28_audits tests.test_phase27_audits \
  tests.test_phase23_coverage tests.test_phase23_acceptance \
  tests.test_phase21_adapter_priority tests.test_phase21_correlation \
  tests.test_phase26_audits tests.test_phase25_audits \
  tests.test_phase24_runtime_integration -q
→ OK
adapter_priority coverage ≥85%; zero_touch_deploy ≥70%
```

## Tip CI evidence (`f6a89a1bbd83dfcf97e29d4d4a2f28189b8865e6`)

| Gate | Result | Workflow run |
|------|--------|--------------|
| Resolver tests | PASS | `48631352296` |
| Security audit (source-security + dependency-audit) | PASS | `48631352498` |
| Staging acceptance | PASS | `48631352253` |
| M6.9 Stability (smoke + monitoring-rules) | PASS | `48631352388` |
| v237-generated-runtime-recovery | PASS | job `149455839163` (run `48631352296`) |

Overall: **15/15** checks completed without failures on tip `f6a89a1`.

## Remaining software blockers (not human-only)

1. Live Technitium/MikroTik/QNAP/Malachov writes remain blocked by design.
2. Global statement coverage climb toward mandate ≥85% (CI gate remains 70%).
3. Live Jira SaaS / NUC zero-touch install not executed.
4. 72h soak tracking prepared only — not fabricated.

## Decision

**CONDITIONAL GO** for Phase XXVIII hermetic effective-priority / topology-evidence / zero-touch stop hardening on CI-green tip `f6a89a1bbd83dfcf97e29d4d4a2f28189b8865e6` (15/15).  
**STOP** for human before merge / NUC / physical / registry fill.
