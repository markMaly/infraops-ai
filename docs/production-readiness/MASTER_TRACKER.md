# Production readiness master tracker

> Active feature release tracking moved to `docs/jarvis-next-generation/RELEASE_TRACKER.md` on branch `feature/jarvis-next-generation`. Historical phase status docs live under `docs/archive/phase-status/`.

Branch: `fix/bug-201-202-forward-quarantine`  
Audited baseline: `981b6152df2939db682ebd1d64f1bc7519a3b696`  
Phase VIII audited HEAD: `2787de3be8a73610c16f770abae49a38dc3e70d3`  
Phase X audited start HEAD: `2685f9c5071bf75a4978ecbb8d782026ce4bcbaf`  
Current RC HEAD: see latest commit on branch (documentation commits must not embed their own SHA)  
Phase XVIII audited HEAD: `4c19850566b90b83a3682fa70e9b070530d1d1de`  
Phase XXI audited HEAD: `8efd01e17f49daf48fcc040dad6a00362809ac9e`  
Phase XXIII start HEAD: `65d52c84fd75ec19e6174daa7d859832b692091d`  
Phase XXIV audited HEAD: `9a198e4eec936b284f5662f8fd11a38296b4c511`  
Updated: 2026-12-12 (Phase XXXVI architecture scaffolding + freeze/lifecycle/catalog gates; STOP for NUC/physical/registry)

| Milestone | Task ID | Priority | Description | Implementation | Tests | Acceptance | Changed files | Commit SHA | CI | Dependencies | Blockers | Next action |
|-----------|---------|----------|-------------|----------------|-------|------------|---------------|------------|----|--------------|----------|-------------|
| GP1.0 | PR36-ARCH | P0 | Clean architecture façade, lifecycle, catalog, freeze CI | Implemented | Done | Pending tip CI | resolver/architecture + canonical facades + tests | pending | Pending | PR35 | physical/NUC | Resolver CI |
| GP1.0 | PR30-CORE | P0 | Real collectors + WAN/DNS admission + engine handoff | Implemented | Done | Pending tip CI | production_adapter_runtime + guards + phase29 tick | pending | Pending | PR29 | physical/NUC | Resolver CI |
| GP1.0 | PR24-RT | P0 | Phase XXIV integrate XXIII into runtime | Implemented | Done | Pending tip CI | phase24_runtime_integration + contracts + tests | pending | Pending | PR23 | physical/NUC | Resolver CI |
| GP1.0 | PR23-CORE | P0 | Phase XXIII remaining software 1–11 | Implemented | Done | Tip `e4a7173` 15/15 | phase23_* + adapters + readiness/UI | `e4a7173` | PASS | — | physical/NUC | Keep |
| GP1.0 | PR21-AUD-007 | P0 | Generated app+executor continuous worker recovery | Implemented | Done | Tip `22af9a1` 15/15 | v237 + runtime E2E + CI job | `22af9a1` | PASS | fixtures | — | Keep |
| GP1.0 | PR21-VERIFY | P0 | Post-mutation verifying + verified-only success | Implemented | Done | Tip `3f96da5` 15/15 | admission + adapters | `3f96da5` | PASS | — | — | Keep |
| GP1.0 | PR21-AUD-008 | P0 | Mode 1 enrollment rollback (registries empty) | Implemented | Done | Tip `3f96da5` 15/15 | mode1_runtime_registration | `3f96da5` | PASS | — | physical | Keep registries empty |
| GP1.0 | PR21-MODE2/3 | P1 | Mode 2 no rollback / Mode 3 no mutate | Implemented | Done | Tip `3f96da5` 15/15 | mode2/mode3 tests | `3f96da5` | PASS | — | — | Keep |
| GP1.0 | PR21-MSTEP+ | P0 | Multi-step/typed/crash/Jira/Memory | Implemented | Done | Tip `8547be3` 15/15 | contracts + phase21 tests | `8547be3` | PASS | — | — | Keep |
| GP1.0 | PR21-CORR/UI | P0 | Correlation + readiness metrics/UI + process identity + adapters | Implemented | Done | Tip `a8f08f7` 15/15 | readiness_observability + root_cause + adapter_priority | `a8f08f7` | PASS | — | physical | Keep |
| GP1.0 | PR18-AUD-001 | P0 | Closure ack requires execution claim + journal | Implemented | Done | Pending tip CI | `staging/agent_entrypoint.py` | pending | Pending | — | — | Resolver CI |
| GP1.0 | PR18-NUC-001 | P0 | NUC inventory host/stop/claims schema 2 | Implemented | Done | Pending tip CI | `scripts/nuc_discovery.py` | pending | Pending | — | live SSH | Operator |
| GP1.0 | PR18-JIRA-001 | P1 | WireMock reopen vs resolve transition ids | Implemented | Done | Pending tip CI | wiremock mappings | pending | Pending | — | live Jira | Staging CI |
| GP1.0 | PR15-CORE | P0 | Independent verify, ledger FSM, enrollment runtime | Implemented | Done | Tip `4c19850` CI green | contracts/ledger/enrollment/admission | `4c19850` | PASS | — | live enroll | Keep |
| GP1.0 | PR14-DUR | P0 | Mandatory durable recovery markers | Implemented | Done | Tip `8b78173` 13/13 | `software_recovery_ledger.py` | `8b78173` | PASS | — | — | Keep |
| GP1.0 | PR14-VER | P0 | Remove fail-open independent verify | Implemented | Done | Tip `8b78173` 13/13 | `software_rollback_contracts.py` | `8b78173` | PASS | — | — | Keep |
| GP1.0 | PR14-FENCE | P0 | Authoritative fencing (int tokens) | Implemented | Done | Tip `8b78173` 13/13 | contracts + platform_fences | `8b78173` | PASS | — | — | Keep |
| GP1.0 | PR14-ENROLL | P1 | Trusted enrollment lifecycle | Implemented | Done | Tip `8b78173` 13/13 | `enrollment_lifecycle.py` | `8b78173` | PASS | — | registries empty | Keep |
| GP1.0 | PR12-BASE | P0 | Phase XII baseline CI green | Documented | N/A | Tip `7ecaa49` 11/11 | PHASE12_STATUS | `7ecaa49` | PASS | — | — | Keep |
| GP1.0 | PR12-TIP | P0 | Phase XII tip CI green | Documented | N/A | Tip `c66c131` 13/13 | PHASE12_STATUS | `c66c131` | PASS | artifact job | — | Keep |
| GP1.0 | PR12-AUD-001 | P0 | Stop must not mask readiness failures | Implemented | Done | Tip `c66c131` CI green | `production_readiness.py` | `c66c131` | PASS | — | — | Keep |
| GP1.0 | PR12-AUD-002 | P0 | Exact agent+executor process identity | Implemented | Done | Tip `c66c131` CI green | readiness + deploy | `c66c131` | PASS | — | — | Keep |
| GP1.0 | PR12-AUD-006 | P0 | Mandatory artifact CI job | Implemented | Done | Tip `c66c131` CI green | resolver-tests.yml | `c66c131` | PASS | fixtures | — | Keep |
| GP1.0 | PX-SIG-001 | P0 | Signature verifier never PASS on False | Implemented | Done | Tip `2b3164d` CI green | `m610_deployment_readiness.py` | `2b3164d` | PASS `48250791249` | signers file | — | Keep |
| GP1.0 | PX-CLI-001 | P0 | Preflight CLI real verify_signature | Implemented | Done | Tip `2b3164d` CI green | readiness + deploy CLIs | `2b3164d` | PASS | — | — | Keep |
| GP1.0 | PX-PRD-001 | P0 | NOT_CONFIGURED must not production GO | Implemented | Done | Tip `2b3164d` CI green | `production_readiness.py` | `2b3164d` | PASS | — | — | Keep |
| GP1.0 | PX-LED-001 | P0 | V2.37 safety ledger + migration admission | Implemented | Done | Follow-up on tip after `2b3164d` | `schema_migration_admission.py` + readiness | pending | Pending | — | — | Resolver CI |
| GP1.0 | PX-STOP-001 | P0 | Strict Emergency Stop + install/execution split | Implemented | Done | Follow-up on tip after `2b3164d` | readiness scopes | pending | Pending | — | Host soak | Resolver CI |
| GP1.0 | PR8-AUD-WIRE | P0 | Production write path claim/finalize | Implemented | Done | Pending CI | `production_device_adapters.py`, `execution_admission.py` | pending | Pending | v2.36 package | Physical acceptance | Resolver CI |
| GP1.0 | PR6-AUD-001 | P0 | Current incident generation at claim | Implemented | Done | Pending CI | `execution_admission.py` | pending | Pending | — | — | Resolver CI |
| GP1.0 | PR6-AUD-002 | P0 | Trust DB before schema mutation | Implemented | Done | Pending CI | `execution_admission.py` | pending | Pending | — | — | Resolver CI |
| GP1.0 | PR6-AUD-003 | P0 | Ambiguous external mutation class | Implemented | Done | Pending CI | `lab_multi_step.py` | pending | Pending | — | — | Resolver CI |
| GP1.0 | PR6-AUD-004 | P0 | Real crash reconciliation | Implemented | Done | Staging PASS `48188963746` | lab + agent + child process | `a62e333` | PASS | — | Container kill matrix | Keep |
| GP1.0 | PR6-AUD-009 | P1 | Real backup/restore + ledger | Implemented | Done | Staging PASS | backup_restore + target ledger | `a62e333` | PASS | — | Soak | Keep |
| GP1.0 | PR6-AUD-010 | P1 | Real process crash reconcile | Implemented | Done | Staging PASS | child process claim exit | `a62e333` | PASS | — | Container kill | Keep |
| GP1.0 | PR6-AUD-011 | P1 | Jira recurrence search/reuse | Implemented | Done | Staging PASS | search_or_create + WireMock | `a62e333` | PASS | — | Request counts | Keep |
| GP1.0 | PR6-AUD-005 | P0 | Permanent replay ledger | Implemented | Done | Pending CI | `recovery_target.py` | pending | Pending | — | — | Staging CI |
| GP1.0 | PR6-AUD-006 | P0 | Identity mismatch fail-closed | Implemented | Done | Pending CI | `recovery_target.py` | pending | Pending | — | — | Staging CI |
| GP1.0 | PR6-AUD-007 | P1 | Crash-safe target storage | Implemented | Done | Pending CI | SQLite target | pending | Pending | — | Kill soak | Staging CI |
| GP1.0 | PR6-AUD-008 | P0 | Final DNS peer recheck | Implemented | Done | Pending CI | `lab_multi_step.py` | pending | Pending | — | — | Resolver CI |
| GP1.0 | PR6-AUD-013 | P0 | Remove failure inject from executor | Implemented | Done | Pending staging | agent + acceptance | pending | Pending | Target URL | — | Staging A |
| GP1.0 | PR6-AUD-014 | P0 | Check finalize_execution | Implemented | Done | Pending CI | `agent_entrypoint.py` | pending | Pending | — | — | Resolver CI |
| GP1.0 | PR6-AUD-015 | P0 | Transactional incident outcome | Implemented | Done | Pending CI | learning/Jira order | pending | Pending | — | Single TX | CI |
| GP1.0 | PR6-AUD-016 | P1 | Jira generation binding | Implemented | Partial | Pending staging | jira_outbox | pending | Pending | WireMock | Recurrence E2E | Scenario I |
| GP1.0 | PR6-AUD-017 | P1 | Staging network isolation | Implemented | Partial | Pending staging | compose internal | pending | Pending | Docker | Isolation probe | Staging CI |
| GP1.0 | PR5-AUD-001 | P0 | DNS fail-open / exact transport evidence | Implemented | Done | Staging CI green at `03116e3` | dns live probe + staging | `d195a4a`…`8c0ebe9` | PASS | — | Live DNS writes | Keep write-blocked |
| GP1.0 | PR5-AUD-002 | P0 | False-positive HTTP recovery evidence | Implemented | Done | Staging CI green at `03116e3` | acceptance_scenarios | `9db9816`…`03116e3` | PASS | — | External target | Continue PR5-AUD-005 |
| GP1.0 | PR5-AUD-003 | P0 | Unverified incident closure | Implemented | Done | Staging CI green at `b79cb1d` | staging close endpoint | `ebaa95e`…`b79cb1d` | PASS | — | Broader lifecycle | Expand closure matrix |
| GP1.0 | PR5-AUD-004 | P0 | Atomic admitted→executing CAS | Implemented | Done | CI green at `e9974fb` | `execution_admission.py`, agent, lab_multi_step | `5f31cec` | PASS | — | Multi-process crash | Keep |
| GP1.0 | PR5-AUD-005 | P1 | External recovery target | Implemented | Done | CI green at `e9974fb` | `recovery_target.py` + transport | `e9974fb` | PASS | — | Scenario A evidence | Expand |
| GP1.0 | PR5-AUD-007 | P1 | Monitoring connectivity | Implemented | Partial | Pending CI | compose + prometheus.yml | pending | Pending | — | Grafana probe | CI |
| GP1.0 | PR5-AUD-008 | P1 | Jira outbox claim states | Implemented | Partial | Pending CI | staging jira_tick | pending | Pending | — | Ambiguous reconcile | CI |
| GP1.0 | PR4-AUD-001 | P1 | QNAP SID contract without truncation | Implemented | Done | Pending CI | `qnap_session.py`, adapters, tests | pending | Pending | — | — | Resolver CI |
| GP1.0 | PR4-AUD-002 | P1 | Staging readiness polling/reliability | Implemented | Workflow | Pending CI | `staging-acceptance.yml` | pending | Pending | Docker | — | Staging CI |
| GP1.0 | PR4-AUD-003 | P0 | Remove runtime safety mocking | Implemented | Smoke guard | Pending CI | `staging/agent_entrypoint.py` | pending | Pending | Trusted DB perms | — | Staging CI |
| GP1.0 | PR4-AUD-004 | P0 | Recovery authority integrity gaps | Implemented | Done | Pending staging | `recovery_authority.py` | pending | Pending | Fence ledger | Device TOCTOU | Expand executor tests |
| GP1.0 | PR4-AUD-005 | P0 | Prevent execute without admission | Implemented | Acceptance HTTP | Pending staging | `staging/agent_entrypoint.py` | pending | Pending | Authority | — | Staging CI |
| GP1.0 | PR4-AUD-006 | P1 | Real Jira adapter via WireMock | Implemented | Partial | Pending staging | wiremock + agent outbox | pending | Pending | jira-mock | Ambiguity cases | Verify outbound HTTP |
| GP1.0 | PR4-AUD-007 | P1 | Incident recurrence generations | Implemented | Acceptance I | Pending staging | resolver_cases lifecycle | pending | Pending | Jira | — | E2E recurrence |
| GP1.0 | PR4-AUD-008 | P1 | Real per-worker heartbeats | Implemented | `/ready` `/metrics` | Pending staging | agent workers | pending | Pending | Prometheus | — | Scrape proof |
| GP1.0 | PR4-AUD-009 | P1 | Independent recovery verification | Implemented | Partial | Pending staging | recovery_verification + probe | pending | Pending | app-target | Window tuning | External probe proof |
| GP1.0 | PR3-AUD-001 | P0 | Enforce recovery authority from DB at write boundary | Done | Done | Re-verify (was mocked) | `recovery_authority.py`, `production_device_adapters.py` | pending | Pending | Trusted DB | — | Keep production NO-GO |
| GP1.0 | PR3-AUD-002 | P0 | Real Emergency Stop executor entrypoint tests | Done | Done | Staging | `test_emergency_stop_write_paths.py` | pending | Pending | AUTH | Host soak | Expand matrix |
| GP1.4.2 | PR3-AUD-003 | P0 | DNS production structured verification contract | Done | Done | Production NO-GO | `dns_operator_release.py`, acceptance | pending | Pending | Verifier enrollment | Live DNS | Keep lab CLI |
| GP1.0 | PR3-AUD-004 | P1 | Functional staging agent entrypoint | Done | Smoke | Staging | `staging/agent_entrypoint.py`, Dockerfile | pending | Pending | Docker | — | CI workflow |
| GP1.0 | PR3-AUD-005 | P1 | Isolated staging compose + monitoring | Done | Smoke | Staging | `staging/docker-compose.yml`, CoreDNS | pending | Pending | Docker | Full scrape proof | Run acceptance |
| GP1.4.3 | PR3-AUD-006 | P1 | Ubuntu network JSON + route/iface bind | Done | Done | Host pending | `ubuntu_host_adapter.py` | pending | Pending | Host probes | — | Periodic collect |
| GP1.4.3 | PR3-AUD-007 | P1 | Ubuntu self-heal admission from state | Done | Done | Lab only | `ubuntu_self_heal_worker.py` | pending | Pending | Watchdog | Prod reboot | Keep disabled |
| GP1.0 | STAGE-E2E | P1 | Staging acceptance scenarios A–J | Done | Done | Staging | `staging/acceptance_scenarios.py` | pending | Pending | Agent URL | Full compose scrape | CI staging job |
| GP1.2 | PR3-AUD-008 | P1 | Collector host evidence integrity | Done | Done | Staging scrape | `m69_collect_once.py` | pending | Pending | Linux host | — | Alert rules |
| GP1.3 | PR3-AUD-009 | P1 | Executable lab rollback adapters | Done | Done | Not production | `lab_rollback_adapters.py` | pending | Pending | Staging | Keep PRODUCTION_* empty | Enrollment |
| GP1.3 | MS-LAB | P1 | Executable lab multi-step DNS→app | Done | Done | Not production | `lab_multi_step.py` | pending | Pending | Staging | Keep PRODUCTION_* empty | Enrollment |
| GP1.4.2 | PR-AUD-001 | P0 | Relational DNS release ledger validation | Done | Done | Lab drill pending | `dns_operator_release.py`, tests | `7f02333` | Pending | — | Live operator drill | Verify CI |
| GP1.4.2 | PR-AUD-002 | P0 | Active reservation always blocks; conflict detection | Done | Done | Lab drill pending | `dns_peer_protection.py`, `dns_recovery_acceptance.py` | `7f02333` | Pending | PR-AUD-001 | — | Verify CI |
| GP1.4.2 | PR-AUD-003 | P0 | Lab vs production release authority; live verify gate | Done | Done | Production NO-GO | `dns_operator_release.py`, `reconciliation_cli.py` | `7f02333` | Pending | Auth enrollment | Live DNS verify | Keep lab-scoped CLI |
| Docs | WIRE-1 | P1 | Runtime wiring matrix | Done | N/A | N/A | `RUNTIME_WIRING_MATRIX.md` | pending | Pending | — | — | Keep current |
| GP1.4.1 | MT-PHYS | Blocker | Live MikroTik PoE/port apply | Intentional stubs | Done | NO-GO | — | — | — | Lab CRS328 | Physical acceptance | Lab only |
| GP1.3 | RB-REG | Blocker | `PRODUCTION_ROLLBACK_ADAPTERS` empty | Intentional | Done | NO-GO | — | — | — | Lab contracts | Physical acceptance | Keep empty |
| GP1.4.10 | MAL-W | Blocker | Malachov remote writes | Observation-only | Done | NO-GO | — | — | — | Write authority | Physical acceptance | Keep NO-GO |

## Decision snapshot

- Software release candidate work continues on PR #3 only (Phase XXV — no new PR / no parallel engine).
- Production physical writes remain **NO-GO**.
- Phase XXV: production paths never seed missing reservation/fence/case; Incident Memory never authorizes mutation.
- DNS global quarantine clears only via relationally validated authorized release; active reservations always block.
- DR digest markers alone never establish verified readiness.
- AI `model_available` is not inference health.
- Lab rollback/multi-step contracts exist but production registries stay empty until acceptance evidence.
- Mode 1 remains the intended production automatic recovery mode; Mode 3 is emergency fallback only.
