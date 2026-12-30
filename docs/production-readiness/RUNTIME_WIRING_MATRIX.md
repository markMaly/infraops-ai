# Runtime wiring matrix

Branch: `fix/bug-201-202-forward-quarantine`  
Updated through Phase XXVIII (effective priority + topology evidence on PR #3; audited start `a287aa0`).

**Production note:** live NUC runs flattened `app.py` / `executor.py` produced by `deploy/manifest.json` upgrades, not `staging/agent_entrypoint.py`. v2.36/v2.37 embed `recovery_authority`, `execution_admission`, tip `production_device_adapters`, and `routeros_access_repair`. Phase XV also embeds `software_recovery_ledger`, `software_rollback_contracts`, and `enrollment_lifecycle` into the v237 safety pack. Production `full_auto_*` → `production_*_write` claims and finalizes via `execution_admission` (compatible with reservation state `claimed` + history fence tokens). Verified finals require independent verification evidence. v2.37 also adds `/ready` and startup claim reconciliation. Post-dispatch uncertainty finalizes as `ambiguous_mutation`. Software-install gates are unified in `scripts/deployment_gates.py` + readiness CLIs (`--signers` required for signature PASS). Phase XXI hermetic CI may override DB/inbox/propose-sock/HTTP-port/`INFRAOPS_EXECUTOR_BASE`/`INFRAOPS_SSH_BIN` without changing production defaults.

| Module | Classification | Runtime entrypoint | Worker | Notes |
|--------|----------------|--------------------|--------|-------|
| `resolver/software_recovery_ledger.py` | Runtime integrated | software contract execute | executor | Authoritative markers + fence binding |
| `resolver/software_rollback_contracts.py` | Runtime integrated | isolated software recovery | executor | Independent verify + typed transports |
| `resolver/enrollment_lifecycle.py` | Runtime integrated | execute enrollment gate | N/A | Default empty; isolated enroll only |
| `resolver/recovery_authority.py` | Runtime integrated | `production_device_adapters` transport writes; staging `/v1/authority/inventory` | N/A | Enforced at final write boundary |
| `resolver/production_device_adapters.py` | Runtime integrated | service/docker/maintenance writes | executor | `authorize_transport_write` → `claim_execution` → mutate → `finalize_execution` |
| `resolver/execution_admission.py` | Runtime integrated | production adapters + staging agent | executor | Accepts `admitted`/`claimed`; materializes fences from history |
| `resolver/dns_operator_release.py` | Runtime integrated | `reconciliation_cli release-dns` | N/A | Lab CLI; production needs enrolled verifier |
| `resolver/ai_backend_health.py` | Runtime integrated | `ai_backend_health_worker` | optional | Enabled by env flag |
| `resolver/cross_site_dr.py` | Runtime integrated | `cross_site_dr_worker` | optional | Attestation verifier enrolled by dir |
| `resolver/ubuntu_host_adapter.py` | Runtime integrated | staging agent + collector | optional | JSON network + admit_self_restart |
| `resolver/ubuntu_self_heal_worker.py` | Runtime integrated | staging heartbeat loop / host worker | optional | Enabled by INFRAOPS_UBUNTU_SELF_HEAL=1 |
| `resolver/qnap_session.py` | Runtime integrated | `integration_http_adapters.qnap_probe` | N/A | Session contract on probe |
| `resolver/routeros_access_repair.py` | Runtime integrated | access enable apply | executor | Authority before CLI write |
| `resolver/wan_autonomous_healing.py` | Runtime integrated | `wan_autonomous_collect` worker | optional | Composes Starlink/Teltonika libs |
| `resolver/remote_site_agent.py` | Runtime integrated | observation ingest | remote | `write_authority_enrolled=True` rejected |
| `staging/agent_entrypoint.py` | Runtime integrated | Docker CMD | staging heartbeats | Functional staging agent; Phase XVIII close ack requires claim+journal |
| `scripts/nuc_discovery.py` | Operator tooling | SSH inventory | N/A | Read-only schema 2; no secrets; not enrollment |
| `resolver/lab_rollback_adapters.py` | Lab only | staging acceptance / unit tests | N/A | Executable; not production |
| `resolver/lab_multi_step.py` | Lab only | staging acceptance / unit tests | N/A | DNS→app harness |
| `scripts/m69_collect_once.py` | Runtime integrated | soak collector unit | timer/CI | Host evidence when configured |
| `resolver/independent_watchdog.py` | Runtime integrated | host watchdog | host | Existing |
| MikroTik PoE/port candidates | Candidate only | lab executors | blocked prod | Physical acceptance required |
| Malachov remote writes | Blocked | observation only | remote | Production writes NO-GO |
| `PRODUCTION_ROLLBACK_ADAPTERS` | Lab only | empty production registry | N/A | Intentional |
| `PRODUCTION_MULTI_STEP_PLANS` | Lab only | empty production registry | N/A | Intentional |
| `resolver/software_rollback_contracts.py` | Software-complete, unenrolled | CI/lab contract exercises only | N/A | AUD-010; registries stay empty |
| `/ready` (v2.37 artifact) | Runtime integrated | flattened `app.py` | N/A | version, stop, claims, recovery_mode, deployed_release |
| Generated `app.py` incident_worker | Runtime integrated | flattened upgrade-chain artifact | continuous | PR21-AUD-007: inbox ingest → resolver_service_tick → executor RPC |
| Generated `executor.py` propose.sock | Runtime integrated | flattened upgrade-chain artifact | N/A | Full-auto service dispatch + fence; hermetic sock path override |
| `v237-generated-runtime-recovery` CI | CI-only acceptance | dual OS processes | mandatory | Separates full-runtime recovery from artifact startup (11) tests |
| `mark_execution_verifying` | Runtime integrated | production write after confirmed apply | executor | Verification-pending claim; fence stays active |
| `mode1_runtime_registration` | Runtime integrated (software) | enrollment DB acceptance | N/A | Mode 1 without filling `PRODUCTION_*` |
| Mode 2 (`rollback_on_failure=False`) | Runtime integrated | software contracts | N/A | Confirmed failure → no automatic stop |
| Mode 3 (observe / stop / missing verifier) | Runtime integrated | software contracts | N/A | Zero mutations |
| `test_software_recovery_runtime_integration` | Runtime integrated (software/hermetic) | claims / Mode 1 / DNS / HTTP | N/A | Production NUC uses flattened artifact + continuous worker; lab transports in this module are acceptance-only — not silent prod fallbacks |
| `tests/recovery_authority_fixtures` | Test-only | unit/integration | N/A | Synthetic seed never imported by production |
| Isolated Jira lifecycle helper | Hermetic acceptance | phase24/25/27 tests | N/A | Not live SaaS; topology/root-cause labels |
| Readiness verified/failure/rollback metrics | Runtime integrated | `/ready` + Prometheus text | N/A | Authoritative claim/journal counts only |
| `adapter_priority` topology P0–P6 | Runtime integrated (software) | continuous worker ordering | optional | Enrollment unchanged by priority; XXVIII effective priority |
| `continuous_worker_mode1_schedule` | Runtime integrated (software) | recommend-only Mode 1 order | N/A | Never authorizes mutation; XXIX optional adapter tick |
| `phase29_worker_adapters` | Runtime integrated (software) | Mode 1 continuous-worker tick | N/A | XXIX/XXX: discovery + collectors; `authorize_mutation=False` |
| `production_adapter_runtime` | Runtime integrated (software) | real collectors + engine handoff | N/A | Existing transports only; drive → `execute_supported_software_adapter` |
| `wan_mutation_guard` / `technitium_redundancy_guard` | Runtime integrated (software) | worker mutation admission | N/A | PR30/31: mandatory enrollment + inventory family + independent mgmt; Technitium lock-before-peer |
| `mint_wan_admission_token` / Mode1 tick bind | Runtime integrated (software) | worker + maintenance writes | N/A | PR31: admission_token binds execution; mode1 phase distinctions |
| `collect_homebridge` / `collect_qnap(auth_probe)` | Runtime integrated (software) | real collector dispatch | N/A | PR31: enrolled health_url / auth_probe only |
| `technitium_autonomous_recovery` | Runtime integrated (software) | 21-step DNS recovery orchestrator | N/A | PR32: guard→Mode1 engine→verify→lock release |
| `operating_modes` | Runtime integrated (software) | Mode rename aliases | N/A | Autonomous / Automatic / Monitoring Only |
| `reservation_lifecycle_snapshot` | Runtime integrated (software) | durable reservation observation | N/A | SQLite ledger only; not in-memory |
| `deploy_readiness_checklist` | Operator tooling | zero-touch deploy readiness | N/A | PR32 §22 checklist; no auto E-Stop clear |
| `continuous_worker_drive_accepted_recovery` | Runtime integrated (software) | planner→engine handoff | N/A | Rejects planner `authorize_mutation=True` |
| `scripts/zero_touch_deploy.py` | Operator tooling | `auto_deploy` in-transaction gates | N/A | AUD-005 tri-state stop; AUD-009 stages + verified rollback |
| Topology UI/Prometheus gauges | Runtime integrated | `/ready` + readiness page | N/A | Observation only |
