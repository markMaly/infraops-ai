# Bug register

| ID | Pri | Status | Area | Summary | Evidence |
|----|-----|--------|------|---------|----------|
| DNS-REL-001 | P0 | Fixed (software) | DNS quarantine | Historical DNS ledgers blocked all writes with no release path | `dns_operator_release`, `release-dns` CLI |
| PR-AUD-001 | P0 | Fixed (software) | DNS release | Superficial release validation / missing relational checks | `validate_release_record`, digest recompute |
| PR-AUD-002 | P0 | Fixed (software) | DNS reservation | Release could clear quarantine while reservation active | active reservation always blocks |
| PR-AUD-003 | P0 | Fixed (software) | DNS authority | Unauthenticated history as sole release basis | lab/production modes + live_verify |
| AI-JRN-001 | P0 | Fixed (software) | AI journal | Malformed `ai_backend` payloads could be persisted | `resolver_ai_backend_journal_payload` |
| OBS-001 | P1 | Fixed (software) | Soak metrics | Missing jira_reopen/closure, orphaned reservation, executor stop file | `m69_queue_monitor.py` |
| COL-001 | P1 | Fixed (software) | Collector | Queue failure could still publish host resource lines | `m69_collect_once.py` |
| PR-AUD-004 | P1 | Fixed (software) | Cross-site DR | Digest marker alone treated as attestation | signed manifest + artifact SHA256 |
| PR-AUD-005 | P1 | Fixed (software) | AI health | Weak schema / non-monotonic persistence | `normalize_probe`, monotonic upsert |
| PR-AUD-006 | P1 | Fixed (software) | Collector | Config errors outside protected entrypoint | `protected_collect` |
| DR-VER-001 | P1 | Fixed (software) | Cross-site DR | Artifact verifier hook unused by worker | `load_artifact_verifier` |
| AI-HP-001 | P1 | Fixed (software) | AI health | No periodic active local probe | `ai_backend_health.py` |
| CI-001 | P1 | Fixed | CI | Push trigger omitted current fix branches | `resolver-tests.yml` |
| AUTH-INV | P0 | Fixed (software) | Write authority | No complete write-path inventory / reusable gate | `recovery_authority.py` |
| BL-PHYS | P0 | Open (external) | MikroTik | Live CRS328 PoE/port apply stubs | Lab enrollment required |
| BL-RB | P0 | Open (external) | Rollback | Empty production rollback registry | Intentional; lab contracts only |
| BL-MAL | P0 | Open (external) | Malachov | Remote writes NO-GO | Observation HMAC only |
| BUG-230 | P1 | Partial | Multi-site keys | PoE/port ledgers not fully site-scoped | Existing backlog |
| AUD-027 | P2 | Partial | Crash matrix | Deeper interrupt matrix open | Existing backlog |
| PX-SIG-001 | P0 | Fixed (software) | Deploy readiness | `verify_signature or True` PASSed False | `_require_signature` exact True |
| PX-CLI-001 | P0 | Fixed (software) | Deploy readiness | Preflight omitted signature verifier | `--signers` CLI wiring |
| PX-PRD-001 | P0 | Fixed (software) | Post-deploy ready | NOT_CONFIGURED counted as GO | mandatory-by-scope |
| PX-LED-001 | P0 | Fixed (software) | V2.37 ledgers | Missing ledger skip / partial recreate | readiness + ensure_execution_schema |
| PX-STOP-001 | P0 | Fixed (software) | Emergency Stop | Missing/invalid could clear via defaults | fail-closed settings load |
| PR14-OPTMARK | P0 | Fixed (software) | Software recovery | Optional durable_marker callback | mandatory `software_recovery_ledger` |
| PR14-FAILOPEN | P0 | Fixed (software) | Software recovery | `independent_verify is None → True` | missing verifier blocks |
| PR14-FENCESTR | P0 | Fixed (software) | Software recovery | Arbitrary fence strings authorized apply | platform_fences int + reservation |
| PR14-ALWAYS RB | P0 | Fixed (software) | Software recovery | Apply always rolled back | `mode=recovery` vs `rollback_exercise` |
| PR14-ENROLL | P1 | Fixed (software) | Enrollment | Validate-only; no enroll lifecycle | durable enroll/suspend/revoke store |
| PR15-AUD-001 | P0 | Fixed (software) | Independent verify | Transport evidence treated as independent | `run_independent_observation` |
| PR15-AUD-002 | P0 | Fixed (software) | Evidence time | Fabricated observation timestamps | require verifier `observed` |
| PR15-AUD-003 | P0 | Fixed (software) | No-op | `no_op` auto-verified | classified terminal; not automatic repair |
| PR15-AUD-004 | P0 | Fixed (software) | Ledger FSM | Phase names without transitions | `TRANSITIONS` + IMMEDIATE CAS |
| PR15-AUD-005 | P0 | Fixed (software) | Terminals | Misleading executing markers | durable terminal on every path |
| PR15-AUD-006 | P0 | Fixed (software) | Multi-step fence | `fence_token=index+1` | synthetic fence rejected |
| PR15-AUD-007 | P1 | Fixed (software) | Release identity | SHA256 used as Git SHA | `release_commit_sha` + `artifact_sha256` |
| PR15-AUD-008 | P1 | Fixed (software) | Revocation | ON CONFLICT reactivated revoked | replay forbidden + history |
| PR15-AUD-009 | P1 | Fixed (software) | Contract digest | Steps excluded from digest | canonical payload with steps |
| PR15-AUD-010 | P0 | Fixed (software) | Enrollment runtime | DB row unused at execute | `require_execution_enrollment` |
| PR15-AUD-011 | P1 | Fixed (software) | Transports | Callback-only systemd/docker | Production*Transport argv runners |
| PR18-AUD-001 | P0 | Fixed (software) | Closure ack | Reservation-only close without execution claim | `close_incident` claim+journal gates |
| PR18-AUD-002 | P0 | Fixed (software) | Evidence contract | Ambiguous observed/expected shapes | dict observed_state; scalar expected_state |
| PR18-NUC-001 | P1 | Fixed (software) | NUC inventory | Missing host/stop/pending/claim projections | `nuc_discovery.py` schema 2 |
| PR18-JIRA-001 | P1 | Fixed (software) | WireMock Jira | Reopen mapping identical to resolve | transition id 11 vs 31 bodyPatterns |
| PR18-JIRA-LIVE | P1 | Open (external) | Jira | Live SaaS adapter acceptance | Isolated WireMock ≠ production Jira |
| PR18-72H | P1 | Open (external) | Stability | 72h soak not run | Procedure only; M6.9 smoke ≠ 72h |
| PR20-AUD-001 | P0 | Fixed (software) | Authority | Unconditional dependency ok=False | Inventory probes in `_authority_evidence` |
| PR20-AUD-002 | P0 | Fixed (software) | Authority | management_independent config flag | Actual management probe |
| PR20-AUD-003 | P0 | Fixed (software) | Docker | Fabricated before_state exited | `observe_docker_container` |
| PR20-AUD-004 | P0 | Fixed (software) | Mutations | Bool-only helper results | Typed mutation detail |
| PR20-AUD-005 | P0 | Fixed (software) | Flatten | `_load_execution_admission` NameError | globals()-first loader |
| PR20-AUD-006 | P0 | Fixed (software) | Enrollment | Write path skipped enrollment | Superseded by PR21 mandatory enrollment |
| PR20-WORKER | P0 | Fixed (hermetic) | Auto worker | Continuous detect→recover E2E | Quarantine regression; live NUC still NO-GO |
| PR20-AUD-009 | P1 | Fixed (software) | Readiness | Manual PID-only process identity | `--discover-processes` fail-closed /proc scan |
| PR20-AUD-010 | P1 | Fixed (software) | UI metrics | No /ready recovery panel | Production Readiness `/ready` metrics |
| PR20-MODE1 | P0 | Open / NO-GO | Rollback | Mode 1 production enrollment | Registries remain empty by policy |
| PR21-AUD-001/002 | P0 | Fixed (software) | Enrollment | Missing enrollment still permitted writes | Mandatory fail-closed enrollment gate |
| PR21-AUD-003 | P0 | Fixed (software) | Dependencies | Empty inventory silent OK | `dependencies_declared_empty` required |
| PR21-AUD-004 | P0 | Fixed (software) | Dependencies | Silent `inventory[:64]` truncate | Oversized inventory rejected |
| PR21-MGMT | P0 | Fixed (software) | Management | TCP/HTTP alone ⇒ independent | Management-plane + identity required |
| PR21-AUD-005 | P0 | Fixed (software) | Authority | Worker mocked `allowed=True` | Real authorize; vendor SSH only doubled |
| PR21-AUD-006 | P0 | Fixed (hermetic) | Verified recovery | Stopped at quarantine | `test_phase21_verified_recovery_e2e.py` |
| PR21-MEM | P1 | Fixed (software) | Incident Memory | verified_repair not persisted on finalize | `resolver_outcomes` + `resolver_memory` on verified_automatic_repair |
| PR21-DEG | P1 | Fixed (software) | Forward reconcile | degraded-after-claim starved | Include degraded + repair prior reconciliation rows |
| PR21-AUD-007 | P0 | Fixed (hermetic) | Generated runtime worker | No dual-process automatic recovery proof | `test_phase21_generated_runtime_worker_e2e.py` + CI `v237-generated-runtime-recovery` |
| PR21-VERIFY | P0 | Fixed (software) | Post-mutation verify | Applied bool success without verify; no verifying claim | `mark_execution_verifying` + verified-only production write return |
| PR21-AUD-008 | P0 | Fixed (hermetic) | Mode 1 rollback | Trusted enrollment registration (not PRODUCTION_* fill) | `mode1_runtime_registration` + `test_phase21_mode1_runtime_rollback.py` |
| PR21-MODE2 | P1 | Fixed (hermetic) | Mode 2 | Auto recover without auto rollback unproven | `test_phase21_mode2_mode3.py` |
| PR21-MODE3 | P1 | Fixed (hermetic) | Mode 3 | Observe-only no-mutation unproven | `test_phase21_mode2_mode3.py` |
