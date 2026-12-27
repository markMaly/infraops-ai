# Phase XX status — Make Automatic Incident Resolution Work in Production Runtime

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Audited HEAD (Phase XVIII baseline):** `79db81b02cc9f0e234e0cc420f61b3d4b81cd192`  
**Evidence tip:** `d01fa305e4d1a52e2ce3b6acb89fb1a26ee3614b` (hermetic worker E2E; **13/13 CI green**)  
**Follow-on tip:** `1a7f4d597a4f92576d083cf91f6d1e12f8c33e38` (readiness discovery + UI recovery metrics)  
**Branch HEAD (CI green):** `7323ea732b0e18e91dddd6761c1b0a85eb3903b8` (**13/13**) — Phase XX CI-safe closeout complete; standing by for human acceptance  
**Release:** V2.37  
**Feature freeze:** no merge · no deploy · no unaccepted physical  
**Updated:** 2026-12-09 Europe/Bratislava

Historical test paths below reflect the audited baseline. The current suites are `tests/test_continuous_worker_quarantine_e2e.py` and `tests/test_generated_runtime_recovery.py`.

## Baseline (audited `79db81b`)

| Metric | Value |
|--------|-------|
| Commits / files / +lines | 403 / 578 / 47,992 |
| Tests | 2182 ran · 2180 passed · 0 failed · 2 skipped |
| Artifact acceptance | 11/11 |
| Coverage | 73.9% stmt / 71% combined · enroll+worker 96% · readiness+contracts 73% |

### CI

| Tip | Result |
|-----|--------|
| `79db81b` (Phase XVIII) | Resolver/security/staging/M6.9 smoke green |
| `f04f5e1` | **13/13** (schema race + artifact recon wait + Bugbot hardening) |
| `d01fa30` | **13/13** (hermetic continuous worker E2E) |
| `7323ea7` | **13/13** (readiness discovery + UI metrics tip pin) |

## Defects closed (this phase)

| ID | Defect | Fix |
|----|--------|-----|
| PR20-AUD-001 | Unconditional `dependency.ok=False` | Inventory-driven probes |
| PR20-AUD-002 | Management independence from config flag | Actual management probe |
| PR20-AUD-003 | Fabricated Docker before_state | `observe_docker_container` + revalidation |
| PR20-AUD-004 | Bool-only helper results | Typed mutation journal detail |
| PR20-AUD-005 | Flatten `mod` NameError | globals()-first loaders |
| PR20-AUD-006 | Enrollment unused on write path | Optional `enrollment_database` gate |
| PR20-AUD-007 | Concurrent schema enrollment race | IMMEDIATE txn + safe COMMIT + lock rejection |
| PR20-AUD-008 | Artifact recon stdout race | Deterministic health+recon wait |
| PR20-AUD-009 | Manual PID-only process identity | `--discover-processes` /proc scan (fail-closed) |
| PR20-AUD-010 | No UI recovery metrics from `/ready` | Production Readiness page `/ready` metrics panel |
| PR20-WORKER | Continuous worker not exercised as sole driver | Hermetic `test_phase20_continuous_worker_e2e.py` |

## Generated-runtime + worker evidence

- `tests/test_phase20_generated_runtime_recovery.py` (7): authority, probes, docker, enrollment gate, typed writes, empty `PRODUCTION_*`
- `tests/test_phase20_continuous_worker_e2e.py`: `resolver_service_tick` sole driver → one claim/mutation; quarantined until independent verify

## Readiness discovery + UI metrics (CI-safe)

- `scripts/production_readiness.py`: `discover_running_processes` + `--discover-processes` (exact path match in cmdline; ambiguous/missing → FAIL)
- `ui/index.html` Production Readiness: live `/ready` cards (ready, stop, unresolved/quarantined claims, recovery mode, physical writes denied)
- Tests: discover exact / ambiguous / evaluate-with-discover GO

## Still incomplete — human / deploy-gated NO-GO blockers

| Area | Status | Why blocked |
|------|--------|-------------|
| Live NUC continuous worker as sole production driver | **NO-GO** | Requires operator deploy + host inventory; feature freeze forbids NUC deploy |
| Mode 1 automatic rollback production enrollment | **NO-GO** | `PRODUCTION_ROLLBACK_ADAPTERS` must stay `{}` until accepted |
| Production multi-step DNS→app plans | **NO-GO** | `PRODUCTION_MULTI_STEP_PLANS` must stay `{}` until accepted |
| Live Jira SaaS | **NO-GO** | WireMock only; no live credentials in freeze |
| Physical adapter estate (MikroTik/QNAP/…) | **NO-GO** | Physical writes unaccepted |
| 72h soak | **NO-GO** | Not run; M6.9 smoke ≠ 72h |
| Prometheus soak dashboards on live NUC | **NO-GO** | Needs deployed soak exporter; CI has rule/dashboard fixtures only |

**Stop for human acceptance:** do not invent deploy, registry fills, or physical writes. Remaining automatic-recovery production authority is gated on operator NUC install + enrollment acceptance outside this freeze.

## Decisions

| Gate | Decision |
|------|----------|
| Software install readiness | **CONDITIONAL GO** (`d01fa30` CI green + discovery/UI follow-on) |
| Automatic recovery (isolated enrolled software + hermetic worker tick) | **CONDITIONAL GO** |
| Automatic recovery Mode 1 production-wide | **NO-GO** |
| Merge / deploy / physical | **NO** |

## NUC

Inventory: `scripts/nuc_discovery.py` schema 2 (docs only). Deploy commands in `DEPLOYMENT_RUNBOOK.md` — **not executed**. Post-deploy readiness may use `--discover-processes` with installed `--agent-path` / `--executor-path`.
