# Phase XX status — Make Automatic Incident Resolution Work in Production Runtime

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Audited HEAD (Phase XVIII baseline):** `79db81b02cc9f0e234e0cc420f61b3d4b81cd192`  
**Evidence tip:** continuous-worker E2E + generated-runtime expansion (see branch HEAD; pin after CI)  
**Release:** V2.37  
**Feature freeze:** no merge · no deploy · no unaccepted physical  
**Updated:** 2026-12-09 Europe/Bratislava

## Baseline (audited `79db81b`)

| Metric | Value |
|--------|-------|
| Commits / files / +lines | 403 / 578 / 47,992 |
| Tests | 2182 ran · 2180 passed · 0 failed · 2 skipped |
| Artifact acceptance | 11/11 |
| Coverage | 73.9% stmt / 71% combined · enroll+worker 96% · readiness+contracts 73% |

### CI on `79db81b`

| Workflow | Run | Conclusion |
|----------|-----|------------|
| Resolver tests | [48369702218](https://github.com/markMaly/infraops-ai/actions/runs/48369702218) | success |
| Release security | [48369702678](https://github.com/markMaly/infraops-ai/actions/runs/48369702678) | success |
| Staging | [48369702308](https://github.com/markMaly/infraops-ai/actions/runs/48369702308) | success |
| M6.9 Stability | [48369702237](https://github.com/markMaly/infraops-ai/actions/runs/48369702237) | success (smoke; extended skipped) |

### CI on tip `f04f5e1` (schema + artifact flake fixes)

All **13/13** checks green on `f04f5e19365d469254f652625123e7cb6b015cc4` (branch subscription).

## Defects closed (this phase)

| ID | Defect | Fix |
|----|--------|-----|
| PR20-AUD-001 | `_authority_evidence` set `dependency.ok=False` unconditionally | Inventory-driven probes (tcp/http/systemd/docker); empty inventory explicit; missing inventory fail-closed |
| PR20-AUD-002 | Management independence from `management_independent` config flag | Actual management probe required; recovery_may_disrupt blocks independence |
| PR20-AUD-003 | Docker before_state fabricated `{Id, State: exited}` | `observe_docker_container` + revalidation; reject running/replaced |
| PR20-AUD-004 | Helper replies collapsed to bool only | Typed mutation outcomes persisted in finalize detail |
| PR20-AUD-005 | Flattened `_load_execution_admission` referenced undefined `mod` after import→pass | Prefer globals() first (generated-runtime safe) |
| PR20-AUD-006 | Enrollment unused on production write path | Optional `enrollment_database` gate via `require_execution_enrollment` |
| PR20-AUD-007 | Concurrent first enrollment race (`missing_safety_ledger`) | `BEGIN IMMEDIATE` + retry; safe COMMIT; claim/finalize map lock/partial to rejection |
| PR20-AUD-008 | Artifact acceptance drained `/health` before reconcile stdout | Deterministic wait for health **and** `startup_reconciliation` |

## Generated-runtime evidence

`tests/test_phase20_generated_runtime_recovery.py` (chained V2.37 executor):

- Config flags alone never establish management/dependency evidence  
- Healthy probe inventory permits; failed dependency blocks  
- Docker start rejects fabricated/running before-state  
- Isolated `production_service_write` completes **exactly one** external mutation with typed `confirmed_applied` journal detail (reservation→claim→write; no manual `decide` RPC)  
- Optional enrollment gate blocks until local software enroll; still leaves `PRODUCTION_*` registries empty  
- Isolated `production_docker_write` with observed exited→running + typed journal  
- Assert `PRODUCTION_ROLLBACK_ADAPTERS` / `PRODUCTION_MULTI_STEP_PLANS` remain `{}`

### Continuous worker E2E (hermetic)

`tests/test_phase20_continuous_worker_e2e.py`:

- Sole driver `resolver_service_tick` → `device_rpc(full_auto_service_start)` → `full_auto_service_dispatch` → `production_service_write`
- Exactly one helper mutation; execution claim + journal `mutation.outcome=confirmed_applied`
- Case/reservation quarantine until independent verification (no silent resolve)
- `PRODUCTION_*` registries remain empty

## Still incomplete (honest)

| Area | Status |
|------|--------|
| Continuous automatic worker end-to-end as sole live driver (detect→recover on NUC) | Hermetic E2E green (`tests/test_phase20_continuous_worker_e2e.py`: `resolver_service_tick` sole driver → one claim/mutation; quarantined until independent verify). Live NUC still not run (no deploy) |
| Mode 1 automatic rollback integration | Software contracts exist; production Mode 1 enrollment still empty by policy |
| Production multi-step DNS→app plan enrollment | Lab engine exists; production registry remains empty |
| Live Jira SaaS | WireMock only |
| Full adapter estate (MikroTik/QNAP/…) | Physical still NO-GO |
| production_readiness auto process discovery | Pending |
| UI/metrics for automatic recovery | Pending |
| 72h soak | Not run |

## Decisions

| Gate | Decision |
|------|----------|
| Software install readiness | **CONDITIONAL GO** (tip `f04f5e1` CI green; evidence tip `e13eadb` CI pending) |
| Automatic recovery (enrolled isolated software) | **CONDITIONAL GO** (generated write-path + enrollment gate + Docker observed-before + hermetic worker-tick E2E) |
| Automatic recovery Mode 1 production-wide | **NO-GO** (registries empty; physical unaccepted) |
| Merge / deploy / physical | **NO** |

## NUC

Inventory command preserved (`scripts/nuc_discovery.py` schema 2). Do not invent host results. Deploy commands remain in `DEPLOYMENT_RUNBOOK.md` — **not executed**.
