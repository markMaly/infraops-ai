# Test matrix

| Suite | Scope | Distinction | Status |
|-------|-------|-------------|--------|
| Unit (`tests/test_*.py`) | Resolver/scripts/upgrades | Hermetic mocks | Required green on PR SHA |
| Sandbox integration | Bubblewrap candidate smoke | Isolated host, not live infra | Required in CI |
| DNS operator release | `test_dns_operator_release` | Mock verify flow + release | Added |
| AI journal validation | `test_ai_backend_journal_validation` | Write-path schema | Added |
| AI backend health | `test_ai_backend_health` | Probe persistence | Added |
| DR artifact verifier | `test_cross_site_dr_artifact_verifier` | Attestation dir | Added |
| Collector partial failure | `test_m69_collect_once` | Queue fail omits resources | Extended |
| Chaos (`test_chaos_*`) | DNS/WAN/DB/switch/cascade | Simulated faults | Present |
| Live integration | Physical adapters | Requires isolated lab | BLOCKED without enrollment |
| 72h soak | M6.9 orchestrator | Real wall-clock only | Procedure prepared (`STABILITY_72H_PROCEDURE.md`); not run / not simulated |
| Phase XI platform contract | `test_m610_deployment_readiness` | Ubuntu 24.04 + systemd | Added (AUD-008) |
| Phase XI artifact identity | `test_production_readiness` | Installed digests + process identity | Added (AUD-009) |
| Phase XI software rollback contracts | `test_software_rollback_contracts` | Unenrolled systemd/docker/config | Added (AUD-010 software) |

| Phase X signature fail-closed | `test_m610_deployment_readiness` | False signature FAIL | Added |
| Phase X production scope | `test_production_readiness` | NOT_CONFIGURED ≠ GO | Added |
| Phase X V2.37 artifact AST/runtime | `test_v237_artifact_ast_runtime` | Generated app/executor | Added |
| Phase X deployment gates | `test_deployment_gates` | Unified software install | Added |
| Deploy rollback fixtures | `test_m610_rollback_validation` | Isolated temp deploy | Required |
| Phase XXI generated-runtime worker | `test_phase21_generated_runtime_worker_e2e` | Dual OS processes; inbox→verified resolve; 1 mutation | Required (mandatory CI job `v237-generated-runtime-recovery`) |
| Phase XXI verified recovery | `test_phase21_verified_recovery_e2e` | Authority + enrollment → verified_automatic_repair | Required |
| Verified recovery finalization | `test_verified_recovery_finalization` | verifying claim; fence release only on verified | Required |
| Phase XXI Mode 1 enrollment rollback | `test_phase21_mode1_runtime_rollback` | Enroll start+rollback; auto rollback; registries empty | Required |
| Phase XXI Mode 2 / Mode 3 | `test_phase21_mode2_mode3` | No auto-rollback; observe blocks mutations | Required |
| Phase XXVII finalize/topology/zero-touch | `test_phase27_audits` | Contract expected_state; enrollment revalidate; P0–P6; zero-touch rollback quarantine | Required |
| Phase XXVIII effective priority / evidence | `test_phase28_audits` | P4→P5/P5→P6; trusted router; WAN contracts; stop tri-state; Technitium lock | Required |
| Phase XXIX worker adapters / guards | `test_phase29_audits` | WAN/Technitium fail-closed; capability/diagnostics | Required |
| Phase XXX real collectors / admission / handoff | `test_phase30_audits` | AUD-001..009 collectors; WAN inventory/lock; DNS lock-before-peer; engine handoff | Required |
| Phase XXXI mandatory enrollment / Mode1 bind | `test_phase31_audits` | WAN enroll+family+mgmt; DNS authenticity; QNAP auth; admission→exec; Homebridge | Required |
| Phase XXXII Technitium autonomous / lifecycle | `test_phase32_audits` | 21-step DNS recovery; mode rename; reservation lifecycle; deploy readiness | Required |
| Recovery authority and verification | `test_isolated_recovery_authority` / `test_recovery_verification_preflight` | Authority seeding deny; genuine verification | Required |
| Event bus durability | `test_event_bus_durability` / `test_event_bus_failure_recovery` / `test_lease_renewal` | Outbox atomicity, consumer claims, fencing, crash recovery, DLQ; continuous lease renewal for long handlers and claimed batches; active Emergency Stop leaves deliveries unacknowledged and retryable | Required |
| Event-driven recovery sandbox | `test_event_driven_recovery_sandbox` | >10K events, replay, projection rebuild, crash and concurrency | Required |

Coverage gate in CI: statement `--fail-under=70` (do not lower). Enrollment+worker `--fail-under=95`. Readiness/contracts/root_cause/adapter_priority progress `--fail-under=70`. Target for RC: ≥85% statements / ≥95% safety-critical; thresholds must not be lowered. Last full-suite measure ~71% overall; safety-critical enrollment+worker ~96%; Phase XXI module cluster climbing via `test_phase21_coverage_gaps.py` — **≥85% overall not claimed**.

Phase XXI hermetic suites: `test_phase21_*.py` (verified recovery, generated runtime, Mode 1–3, multi-step enrollment, crash/restart, coverage gaps), plus `test_typed_mutation_verification.py`, `test_upstream_recovery_correlation.py`, `test_recovery_readiness_metrics.py`, `test_adapter_priority_inventory.py`, `test_deployed_process_identity.py`, `test_jira_isolated_http_lifecycle.py`, `test_verified_incident_memory_reuse.py`, `test_recovery_authorization_boundaries.py`, and `test_verified_recovery_finalization.py`.

Phase XII: additional CI report gates enrollment + worker diagnostics at ≥95%, and readiness/contracts progress report at ≥70 (global unchanged).

Phase XIV: `tests/test_software_recovery_functional.py` must fail against optional-marker / fail-open-verify / string-fence incomplete implementations.

Phase XV: `tests/test_software_recovery_integrity.py` must fail against transport-as-independent-evidence, fabricated timestamps, false no-op verify, synthetic multi-step fences, revoked enrollment replay, and `applied=True`-only verified finals.

Phase XVIII: `tests/test_incident_closure_ack.py` must reject missing/inconsistent execution claims/journals and dict `expected_state`. `tests/test_nuc_discovery.py` covers schema 2 host inventory without secret leakage.

Skipped in main suite (exactly two when dnspython absent / soak unset): `test_dns_zone_sync_review` (optional dnspython), `test_long_soak` (requires `INFRAOPS_SOAK_SECONDS`). M6.9 CI smoke is separate from 72h.
