# Phase III status

Branch: `fix/bug-201-202-forward-quarantine`  
Audited baseline: `d999824bac74c4dc5681f1bebef2a425dc985355`  
Implementation HEAD at last update: see branch tip (do not embed self-SHA in docs commits)  
Production decision: **NO-GO**

| Task | Root cause | Implementation | Regression tests | Runtime/integration | CI | Acceptance blocker |
|------|------------|----------------|------------------|---------------------|----|--------------------|
| PR3-AUD-001 | Caller booleans trusted | DB-backed `require_write_authority` / transport wiring | `test_recovery_authority` | production adapters + staging `/v1/authority` | Pending | Live host fencing |
| PR3-AUD-002 | Helper-only stop tests | Executor entrypoint stop tests + lab stop paths | `test_emergency_stop_write_paths` | staging emergency-stop API | Pending | Host soak file |
| PR3-AUD-003 | Bare True production verify | Structured production evidence contract | `test_dns_operator_release` | CLI release path | Pending | Enrolled verifier |
| PR3-AUD-004 | Placeholder Dockerfile CMD | `staging/agent_entrypoint.py` | smoke + scenarios | Compose health/ready | Pending | Full scrape proof |
| PR3-AUD-005 | Incomplete staging isolate | Compose network/services/CoreDNS/Grafana | acceptance workflow | staging stack | Pending | Full Prometheus targets |
| PR3-AUD-006 | Text route parsing | iproute2 JSON + iface-bound health | `test_ubuntu_host_adapter` | collect helper | Pending | Live host |
| PR3-AUD-007 | Flag/boolean self-heal | `ubuntu_self_heal_worker` + admit binding | `test_ubuntu_self_heal_worker` | staging heartbeat loop | Pending | Lab accept reboot |
| PR3-AUD-008 | Host evidence optional | Required host group + exact ints + alerts | `test_m69_collect_once`, rules tests | staging exporter path | Pending | Live scrape |
| PR3-AUD-009 | Static rollback contracts | Executable lab adapters + journal | `test_lab_rollback_adapters` | acceptance F | Pending | Keep PRODUCTION_* empty |
| Multi-step | Static plans | `lab_multi_step` DNS→app | `test_lab_multi_step` | acceptance A/C/G/H | Pending | Keep PRODUCTION_* empty |

## Separation

- **Implemented / integrated:** software paths above.
- **Accepted for production:** none. Physical MikroTik/Malachov/reboot writes remain blocked.
