# Phase XXVII status — topology priority, finalize hardening, zero-touch deploy

Historical test names below are retained for the audited revision. Current suites include `tests/test_software_recovery_acceptance.py`, `tests/test_software_recovery_runtime_integration.py`, `tests/test_generated_recovery_claim_lifecycle.py`, `tests/test_isolated_recovery_authority.py` and `tests/test_recovery_verification_preflight.py`.

**Audited start HEAD:** `fd7f08d38f5aa7872d6804301a5f5f74b08adde4`  
**Software tip:** `a287aa07328a8a515addc1fc46fdad5db8dde538` (implementation `c32d73f`)  
**CI-green tip:** `a287aa07328a8a515addc1fc46fdad5db8dde538` (**15/15**)  
**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3 only)  
**Release:** V2.37  
**Updated:** 2026-12-10 20:20 CET (Europe/Bratislava)  
**Freeze:** no merge · no NUC · no physical · `PRODUCTION_*` empty · no parallel engine

## Mandate → evidence

| Audit | Requirement | Fix | Classification | Tests |
|-------|-------------|-----|----------------|-------|
| PR27-AUD-002 | Confirmed terminal persistence; never ok after failed finalize | `finalize_verified_claim` requires claim `resolved` + terminal ok/finalized/committed; else reconcile | Unit | `test_phase27_audits` |
| PR27-AUD-003 | expected_state from trusted contract only | `contract_expected_state` arg; reject verification `expected_state` | Unit | aud002/003/004 |
| PR27-AUD-004 | Strict verification identity + typed mutation_outcome | Required dispatch/incident/generation/resource/operation/executor/fence/observed/verifier; no applied=True default | Unit | aud002/003/004 |
| PR27-AUD-005 | Multi-step per-step terminals + parent plan | `parent_plan` journal; UNKNOWN ≠ success; resolved claims required | Simulated protocol | aud005/006 |
| PR27-AUD-006 | Per-step enrollment before mutation | `enrollment_revalidate` mandatory; deny finalizes claim without mutating | Simulated | aud005/006 |
| Topology P0–P6 | Replace adapter priority with topology-aware levels | `resolver/adapter_priority.py` classify/discover/schedule; secondary `ADAPTER_PRIORITY` preserved | Unit | topology tests |
| Scheduler | Continuous-worker topology ordering | `prioritize_due_cases(..., topology_levels=)` + `schedule_by_topology_priority` | Unit | topology + correlation |
| PR27-AUD-007 | App alive before DNS fail | `topology_multistep_app_alive_before_dns` | Simulated | aud007 |
| Adapters/WAN/DNS | CCR/WAN/Technitium guards; no invented APIs | `wan_mutation_guard`, `technitium_dual_disruptive_guard`; inventory topology defaults | Unit | topology |
| PR27-AUD-008 | Mode 1 + Memory/Jira/UI/metrics | Mode 1 path preserved; memory topology context; Jira priority/root-cause; UI + Prometheus topology gauges | Unit + simulated | aud008 |
| PR27-AUD-009 | Zero-touch deploy + rollback/quarantine | `scripts/zero_touch_deploy.py` in-transaction gates; `auto_deploy` wired; Emergency Stop preserved | Unit | aud009 |

## Local verification

Historical command names below refer to the tested revision; the adapter priority, correlation and readiness metrics suites are now `test_adapter_priority_inventory`, `test_upstream_recovery_correlation` and `test_recovery_readiness_metrics`.

```text
INFRAOPS_DEPLOYMENT=test python3 -m unittest \
  tests.test_phase27_audits tests.test_phase26_audits tests.test_phase25_audits \
  tests.test_phase24_runtime_integration tests.test_phase24_generated_runtime_lifecycle \
  tests.test_phase21_adapter_priority tests.test_phase21_correlation \
  tests.test_phase23_acceptance tests.test_phase21_readiness_metrics \
  tests.test_deployment_gates -q
→ OK
```

## Tip CI evidence (`a287aa07328a8a515addc1fc46fdad5db8dde538`)

| Gate | Result | Workflow run |
|------|--------|--------------|
| Resolver tests | PASS | `48625630823` |
| Security audit (source-security + dependency-audit) | PASS | `48625630873` |
| Staging acceptance | PASS | `48625630779` |
| M6.9 Stability (smoke + monitoring-rules) | PASS | `48625631438` |
| v237-generated-runtime-recovery | PASS | job `149435448357` (run `48625630823`) |

Overall: **15/15** checks completed without failures on tip `a287aa0`.

## Skipped investigation (3 toward zero)

1. `test_dns_zone_sync_review` — optional dnspython absent in default CI image.
2. `test_long_soak` — requires `INFRAOPS_SOAK_SECONDS` (not set in PR CI).
3. M6.9 `extended` job — intentionally skipped unless extended soak requested (not 72h).

## Remaining software blockers (not human-only)

1. Live Technitium/MikroTik/QNAP/Malachov writes remain blocked by design.
2. Global statement coverage climb toward mandate ≥85% (CI gate remains 70%).
3. Live Jira SaaS not exercised.
4. Zero-touch path is hermetic/unit + auto_deploy wiring — not an authorized NUC deploy.
5. 72h soak tracking prepared only — not fabricated.

## Decision

**CONDITIONAL GO** for Phase XXVII hermetic topology/finalize/zero-touch hardening on CI-green tip `a287aa07328a8a515addc1fc46fdad5db8dde538` (15/15).  
**STOP** for human before merge / NUC / physical / registry fill.
