# Runtime wiring matrix

Branch: `fix/bug-201-202-forward-quarantine`  
Updated during Phase X (V2.37 production readiness gates).

**Production note:** live NUC runs flattened `app.py` / `executor.py` produced by `deploy/manifest.json` upgrades, not `staging/agent_entrypoint.py`. v2.36/v2.37 embed `recovery_authority`, `execution_admission`, tip `production_device_adapters`, and `routeros_access_repair`. Production `full_auto_*` → `production_*_write` claims and finalizes via `execution_admission` (compatible with reservation state `claimed` + history fence tokens). v2.37 also adds `/ready` and startup claim reconciliation. Post-dispatch uncertainty finalizes as `ambiguous_mutation`. Software-install gates are unified in `scripts/deployment_gates.py` + readiness CLIs (`--signers` required for signature PASS).

| Module | Classification | Runtime entrypoint | Worker | Notes |
|--------|----------------|--------------------|--------|-------|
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
| `staging/agent_entrypoint.py` | Runtime integrated | Docker CMD | staging heartbeats | Functional staging agent |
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
