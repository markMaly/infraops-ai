# V2.38 vs V2.38.1 worker parity
**69** workers started via `infraops_main_startup` → `start_observed_worker`.

| Worker | V2.38 | V2.38.1 |
|--------|-------|--------|
| `advanced_diagnostics_worker` | yes | yes |
| `ai_compute_scheduler_worker` | yes | yes |
| `capacity_worker` | yes | yes |
| `certificate_health_worker` | yes | yes |
| `compliance_worker` | yes | yes |
| `continuous_inspection_worker` | yes | yes |
| `cross_site_connectivity_worker` | yes | yes |
| `cross_site_dr_worker` | yes | yes |
| `device_classification_worker` | yes | yes |
| `diagnostic_workflow_selection_worker` | yes | yes |
| `distributed_incidents_worker` | yes | yes |
| `engineering_backlog_worker` | yes | yes |
| `fibaro_health_worker` | yes | yes |
| `fibaro_twin_worker` | yes | yes |
| `hdhomerun_tv_worker` | yes | yes |
| `healing_worker` | yes | yes |
| `hidden_problem_detection_worker` | yes | yes |
| `incident_evidence_confidence_worker` | yes | yes |
| `infra_inventory_worker` | yes | yes |
| `infra_model_evaluation_worker` | yes | yes |
| `infrastructure_briefing_worker` | yes | yes |
| `infrastructure_evolution_worker` | yes | yes |
| `infrastructure_simulation_worker` | yes | yes |
| `integration_worker` | yes | yes |
| `km_sync_worker` | yes | yes |
| `local_ai_benchmark_worker` | yes | yes |
| `local_ai_hardware_worker` | yes | yes |
| `local_model_finetune_worker` | yes | yes |
| `maintenance_calendar_worker` | yes | yes |
| `malachov_integration_worker` | yes | yes |
| `mikrotik_config_drift_worker` | yes | yes |
| `mikrotik_management_path_worker` | yes | yes |
| `mikrotik_poe_recovery_worker` | yes | yes |
| `mikrotik_port_recovery_worker` | yes | yes |
| `mikrotik_router_health_worker` | yes | yes |
| `mikrotik_script_recovery_worker` | yes | yes |
| `multiwan_intelligence_worker` | yes | yes |
| `nas_health_worker` | yes | yes |
| `netatmo_heating_worker` | yes | yes |
| `nl_investigation_worker` | yes | yes |
| `nuc_control_plane_worker` | yes | yes |
| `offline_independence_worker` | yes | yes |
| `operational_memory_advanced_worker` | yes | yes |
| `personal_automation_worker` | yes | yes |
| `personal_dashboard_worker` | yes | yes |
| `personalized_awareness_worker` | yes | yes |
| `platform_reliability_worker` | yes | yes |
| `plex_media_worker` | yes | yes |
| `port_intelligence_worker` | yes | yes |
| `predictive_prevention_worker` | yes | yes |
| `preventive_maintenance_worker` | yes | yes |
| `qnap_storage_worker` | yes | yes |
| `raspberry_pi_fleet_worker` | yes | yes |
| `recovery_eligibility_worker` | yes | yes |
| `recovery_readiness_worker` | yes | yes |
| `remote_site_agent_worker` | yes | yes |
| `root_cause_discovery_worker` | yes | yes |
| `site_architecture_worker` | yes | yes |
| `smarthome_battery_worker` | yes | yes |
| `smarthome_dashboard_worker` | yes | yes |
| `smarthome_dependency_worker` | yes | yes |
| `smarthome_health_worker` | yes | yes |
| `technitium_fleet_worker` | yes | yes |
| `topology_inventory_worker` | yes | yes |
| `voice_interface_worker` | yes | yes |
| `wan_autonomous_healing_worker` | yes | yes |
| `wan_health_worker` | yes | yes |
| `wifi_rf_worker` | yes | yes |
| `zyxel_wifi_worker` | yes | yes |

## Supervisor (also started)

`incident_worker`, `resolver_jira_worker` via `WorkerSupervisor` inside `infraops_main_startup` (same as V2.38 `__main__`).

`ubuntu_self_heal_worker` remains defined-but-not-auto-started (parity with V2.38).
