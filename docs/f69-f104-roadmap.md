# JARVIS Owner Infrastructure Roadmap (F69–F104)

Branch: `fix/f4-coverage-completion`. Extends F01–F68 for Bernolákovo / Malachov inventory.
Advanced diagnostics / independence / automation: see `docs/f105-f140-roadmap.md`.
Autonomous self-healing continuation: see `docs/f141-f200-roadmap.md`.
Statuses: `done` | `partial` | `planned`. Physical acceptance defaults to `pending`.
Inventory listed in the feature brief is architectural context, not enrollment authorization.

## M13 – Advanced Network Intelligence

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F69 | Automatic Network Device Classification | partial | `device_classification` over ARP/FDB/DHCP/LLDP + OUI |
| F70 | Zyxel Wi-Fi Intelligence | partial | `zyxel_wifi` Nebula OpenAPI adapter (discover capabilities) |
| F71 | Intelligent Wi-Fi Roaming / RF Optimization | partial | `wifi_rf_optimizer` recommendations only |
| F72 | Physical Network Port Intelligence | partial | `port_intelligence` over RouterOS link/FDB evidence |
| F73 | MikroTik Multi-WAN Intelligence | partial | `multiwan_intelligence` extends `wan_health` (no overwrite) |
| F74 | Network Connectivity Investigation | partial | `connectivity_investigation` over troubleshooting + locate |

## M14 – Smart Home Intelligence

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F75 | Fibaro HC3 Smart Home Digital Twin | partial | `fibaro_twin` projects enrolled rooms/devices without secrets |
| F76 | Smart Home Integration Health | partial | `smarthome_integration_health` multi-vendor aggregator |
| F77 | Netatmo Heating Intelligence | partial | `netatmo_heating` official API, observation only |
| F78 | Smart Home Dependency Recovery | partial | `smarthome_dependency_recovery` correlates AP/integration causes |
| F79 | Battery and Maintenance Intelligence | partial | `smarthome_battery` sparse-safe predictions |
| F80 | Smart Home Operational Dashboard | partial | `smarthome_dashboard` read-only; locks/cameras blocked |

## M15 – Autonomous System Management

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F81 | Raspberry Pi Fleet Management | partial | `raspberry_pi_fleet` DNS1/DNS2 redundancy-safe proposals |
| F82 | Technitium DNS Fleet Intelligence | partial | `technitium_fleet` drift compare; no blind overwrite |
| F83 | NUC Control Plane Health | partial | `nuc_control_plane` independent probes required |
| F84 | QNAP Storage Intelligence | partial | `qnap_storage` layered on `nas_health`; no rebuild writes |
| F85 | Plex and Media Infrastructure | partial | `plex_media` playback-safe; correlates storage/network/DNS |
| F86 | HDHomeRun Television Infrastructure | partial | `hdhomerun_tv` local discover/status only |

## M16 – Distributed Multi-Site Infrastructure

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F87 | Multi-Site Infrastructure Architecture | partial | `site_architecture` site-scoped global IDs |
| F88 | Malachov Infrastructure Integration | partial | `malachov_integration` local vs management split |
| F89 | Independent Remote Site Agent | partial | `remote_site_agent` buffer only; no write replay |
| F90 | Cross-Site Connectivity Intelligence | partial | `cross_site_connectivity` dual-site probes |
| F91 | Distributed Incident Coordination | partial | `distributed_incidents` evidence-backed groups |
| F92 | Cross-Site Disaster Recovery | partial | `cross_site_dr` planning/tests; failover off |

## M17 – Advanced Personal JARVIS Intelligence

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F93 | Personalized Infrastructure Awareness | partial | `personalized_awareness` confirmed vs planned; no auth |
| F94 | Infrastructure Natural Language Investigation | partial | `nl_investigation` evidence-backed workflows only |
| F95 | Context-Aware Personal Dashboard | partial | `personal_dashboard` en/sk; critical over generic |
| F96 | Proactive Infrastructure Briefing | partial | `infrastructure_briefing` change-only digests |
| F97 | Voice-Ready JARVIS Interface | partial | `voice_interface` authenticated read-only |
| F98 | Personalized Maintenance Calendar | partial | `maintenance_calendar` DNS redundancy guard |

## M18 – Engineering Intelligence and Platform Evolution

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F99 | Local AI Hardware Readiness | partial | `local_ai_hardware` NUC control plane; no desktop-GPU assume |
| F100 | Intelligent Local AI Compute Scheduling | partial | `ai_compute_scheduler` extends `ai_power`; protect workloads |
| F101 | Infrastructure-Specific Model Evaluation | partial | `infra_model_evaluation` sanitized incident datasets |
| F102 | Local Model Fine-Tuning Preparation | partial | `local_model_finetune` on `training_pipeline`; no self-policy rewrite |
| F103 | Engineering Backlog Intelligence | partial | `engineering_backlog` proposals only; no self-deploy |
| F104 | Infrastructure Evolution Planner | partial | `infrastructure_evolution` no invented prices/specs |

## Safety invariants

- Unknown devices are never auto-enrolled for privileged operations.
- Randomized MACs must not merge unrelated identities.
- Upstream FDB sightings never prove direct physical attachment.
- Wireless / heating / lock changes require supported adapters, enrollment, and explicit authorization.
- Do not expose household device names or values to cloud AI providers.
- Do not assume disconnected optical WAN or undocumented vendor endpoints.
- Do not auto-restart Smart Home devices, rebuild QNAP pools, or interrupt active Plex/HDHomeRun sessions.
- NUC self-health must not rely exclusively on its own Grafana/Prometheus.
- Technitium maintenance must preserve at least one independently verified DNS service.
- Do not assume identical IP addressing across sites or auto-classify a remote site failed on tunnel loss.
- Never auto-replay queued remote-site infrastructure writes or enable cross-site failover without verified capacity.
- Personal preferences and voice requests never authorize writes or security-sensitive Smart Home actions.
- NL answers must not invent device data; maintenance calendar must not schedule DNS1 and DNS2 together.
- Do not assume a desktop GPU is the dedicated inference server; never interrupt protected inference.
- Models must not rewrite safety policies; JARVIS must not auto-modify/merge/deploy its own code.
- Evolution plans must not invent hardware specifications or purchase prices.
