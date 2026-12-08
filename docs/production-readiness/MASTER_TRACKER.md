# Production readiness master tracker

Branch: `fix/bug-201-202-forward-quarantine`  
Audited baseline: `88c1e7638849801fa4ebfa2e1950d7fb30bf1c4b`  
Current RC HEAD: see latest commit on branch (documentation commits must not embed their own SHA)  
Updated: 2026-12-08 (Phase V continuation)

| Milestone | Task ID | Priority | Description | Implementation | Tests | Acceptance | Changed files | Commit SHA | CI | Dependencies | Blockers | Next action |
|-----------|---------|----------|-------------|----------------|-------|------------|---------------|------------|----|--------------|----------|-------------|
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

- Software release candidate work continues on PR #3 only.
- Production physical writes remain **NO-GO**.
- DNS global quarantine clears only via relationally validated authorized release; active reservations always block.
- DR digest markers alone never establish verified readiness.
- AI `model_available` is not inference health.
- Lab rollback/multi-step contracts exist but production registries stay empty until acceptance evidence.
