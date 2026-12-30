# FR-01…FR-15 Capability Audit Matrix

Imported from the JARVIS Next Generation capability audit (branch `feature/jarvis-next-generation`).
Use with `RELEASE_TRACKER.md` and `FR01_AUDIT.md`.

**Repo:** `/agent/repos/infraops-ai`  
**Branch:** `feature/jarvis-next-generation`  
**Scope:** Map epics to **existing** code only (no implementation plan).  
**Related:** `internal/v238-f1-f2-f10-f11-architecture-audit.md`, `internal/v238-intelligent-infrastructure-brief.md` (note: brief F# ≠ this FR#).

**Legend:** Maturity = `solid` | `partial` | `scaffold` | `stub`.  
**Stub/TODO flags** called out explicitly.

---

## Cross-cutting findings

| Topic | Finding |
|-------|---------|
| **Upgrade sprawl** | `upgrades/` has **18** scripts + `upgrade-infraops-cloudflare-read.py` (~4.3k LOC). Pattern: string-patch / `flatten_module` into staged `source/app.py`. Chain v222→v238; tests per version but **no shared upgrade library** — high duplication of flatten/patch helpers. |
| **Presentation hotspots** | Clean `resolver/presentation/api/` is thin (`health.py` only). Real UI/API logic lives in **`ui/index.html` (~1829 LOC)**, **`ui/modules/ux-overhaul.js` (~874, largely duplicated into index)**, **`source/app.py` (~1621)** plus upgrade-injected routes. Settings page in index composes dozens of domain fetches (WAN, Fibaro, capacity, compliance…). |
| **Bytecode** | CI rejects tracked `*.pyc` / `__pycache__` (`.github/workflows/resolver-tests.yml`). Local `__pycache__` dirs exist untracked (expected). |
| **Version drift** | `deploy/manifest.json` / `scripts/release_artifacts.py` / `pyproject.toml` aligned to **2.38** on this branch (verify tip before release). |
| **Layered arch vs monolith** | Phase XXXVI packages exist under `resolver/{domain,application,infrastructure,presentation,architecture,bootstrap}` but **~295 flat modules** remain under `resolver/*.py` (classified as `legacy` in boundary rules with temporary exceptions). |

---

## Matrix

### FR-01 Architecture / clean code

| | |
|--|--|
| **Primary modules** | `resolver/architecture/{layers,dependency_graph,module_map,production_freeze,device_catalog,remediation_lifecycle,ai_providers,config_startup}.py`; `scripts/architecture_boundaries.py`; layered pkgs under `resolver/domain|application|infrastructure|presentation|bootstrap`; docs `docs/architecture/ARCHITECTURE.md`, `MODULE_CONSOLIDATION.md` |
| **Missing / placeholder** | Deep split of monoliths deferred (`runtime.py` ~3.5k, `software_rollback_contracts.py` ~2.6k); presentation package almost empty; temporary cycle/wildcard exceptions still allowed; upgrade scripts remain string-surgery not layered migrations |
| **Key tests** | `tests/test_phase36_architecture.py`, `tests/test_phase37_bug_hunt.py` (boundaries OK); CI job Architecture boundary + Reject tracked bytecode |
| **Duplication risk** | **Medium** — short aliases + moved packages + flat `resolver/*.py` coexist; forbidden basenames gated in CI |
| **Maturity** | `partial` (gates solid; tree still mostly flat legacy) |

---

### FR-02 JARVIS UI redesign

| | |
|--|--|
| **Primary modules** | `ui/index.html`, `ui/modules/ux-overhaul.{js,css}`, `ui/manifest.webmanifest`, `ui/sw.js`, `scripts/build_ui.py`; Command Center nav (Overview, Incidents, Infrastructure, Topology, Jarvis, …); guided diagnostic `ACTIONS` + `#guide` dialog (= “dashboard questions”) |
| **Missing / placeholder** | Realtime/WebSocket not first-class; `ui/v233_extensions.py` has **TODO** (`populate preventive_diagnostics`); `ui/v233_smart_ui.py` parallel shell; **live** `/intelligent-discovery` + `/topology` overlay now preferred in `ux-overhaul.js` (static `DEVICE_CATALOG` fallback only); mock servers for screenshots (`scripts/ui_mock_server.py`) |
| **Key tests** | `tests/test_production_ui_ux.py`, `test_ui_viewport_matrix.py`, `test_ui_transport_contract.py`, `test_jarvis_login_ui_contract.py`, `test_command_center_v238.py`, `test_final_release_candidate_playwright.py` |
| **Duplication risk** | **High** — `DEVICE_CATALOG`, Command Center section map, and large page renderers duplicated between `index.html` and `ux-overhaul.js` |
| **Maturity** | `partial` → `solid` for shell/auth UX; Command Center content still overlays static catalogs |

---

### FR-03 Auth / onboarding

| | |
|--|--|
| **Primary modules** | `resolver/admin_browser_auth.py` (Argon2id, sessions SQLite, CSRF cookie/header, rate-limit login failures); `scripts/jarvis_admin_init.py`; upgrade wiring in `upgrades/upgrade-infraops-v238.py` (`/auth/login|logout|password`, `application_admin_authorized`); Bearer `INFRAOPS_INTEGRATION_ADMIN_TOKEN` retained for M2M |
| **Missing / placeholder** | Full RBAC / multi-user roles beyond single admin; argon2 soft-import fail-closed; `pass` in exception paths for cookie/state IO (defensive, not stubs) |
| **Key tests** | `tests/test_admin_browser_auth.py`, `test_upgrade_v238_admin_auth.py`, `test_jarvis_login_ui_contract.py` |
| **Duplication risk** | **Low–medium** — auth gate still string-patched into flattened runtime; old Bearer-only paths in older upgrades |
| **Maturity** | `solid` for single-admin session auth |

---

### FR-04 Intelligent incidents (correlation, RCA, Jira, verification)

| | |
|--|--|
| **Primary modules** | `incident_correlation.py`, `root_cause.py`, `rca_engine.py`, `rca_review.py`, `root_cause_discovery.py`, `metric_correlation.py`, `log_correlation.py`, `jira_sync.py`, `problem_lifecycle.py`, `problem_management.py`, `distributed_incidents.py`; verification: `dns_recovery_verification.py`, `mikrotik_verification_pipeline.py`, `domain/verification/independent_evidence.py`, recovery orchestration phases |
| **Missing / placeholder** | No single “incident brain” — many parallel correlators; Jira often hermetic/WireMock (`device_catalog`: live SaaS NO-GO for authority); AI RCA review is advisory |
| **Key tests** | `test_incident_correlation.py`, `test_root_cause.py`, `test_rca_engine.py`, `test_log_rca_completion.py`, `test_jira_*.py`, `test_upstream_recovery_correlation.py`, `test_phase21_verified_recovery_e2e.py`, `test_gp010_incident_lifecycle.py` |
| **Duplication risk** | **High** — `root_cause` vs `rca_engine` vs `root_cause_discovery`; metric/log/incident correlation stacks; repair planners overlap |
| **Maturity** | `solid` for gated recovery/verification; `partial` for unified intelligent incident UX |

---

### FR-05 Predictive monitoring (capacity / trends)

| | |
|--|--|
| **Primary modules** | `capacity_prediction.py` (enrollment, Prometheus query, forecast, worker/snapshot); `predictive_prevention.py`; related: `certificate_health.py`, `preventive_maintenance.py`, `hidden_problem_detection.py` |
| **Missing / placeholder** | Forecast is threshold/history based — not ML; depends on enrollment + scrape availability; UI settings card only |
| **Key tests** | `test_capacity_prediction.py`, `test_predictive_prevention.py`, `test_certificate_health.py`, `test_preventive_maintenance.py` |
| **Duplication risk** | **Medium** — capacity vs predictive_prevention vs preventive_remediation overlap on “warn early” |
| **Maturity** | `partial` |

---

### FR-06 Dynamic topology (Bernolákovo / Malachov devices)

| | |
|--|--|
| **Primary modules** | `site_architecture.py`, `malachov_integration.py`, `cross_site_connectivity.py`, `cross_site_dr.py`, `topology_{graph,inventory,memory,changes}.py`, `intelligent_discovery.py`, `device_classification.py`, `architecture/device_catalog.py`, `remote_site_agent.py` |
| **Missing / placeholder** | Discovery is **observation-fed** (unavailable → explicit unavailable; no live SNMP/ARP collectors per family wired end-to-end); UI inventory now **merges live discovery/topology** over static catalog fallback; Hue/Nanoleaf/Tapo/Nuki still mostly classifier + capability-matrix depth (not full live adapters) |
| **Key tests** | `test_topology_*.py`, `test_intelligent_discovery_v238.py`, `test_routeros_topology_read.py`, `test_m16_multisite.py`, cross-site DR tests |
| **Duplication risk** | **High** — backend site/topology modules vs UI static catalog vs `DEVICE_CATALOG` Python vs discovery `TARGET_FAMILIES` |
| **Maturity** | Backend site identity: `solid`; live dynamic map: `scaffold`/`partial` |

---

### FR-07 Autonomous network optimization (WAN Starlink/Teltonika, Wi-Fi)

| | |
|--|--|
| **Primary modules** | `wan_health.py`, `wan_recovery.py`, `wan_route_recovery.py`, `wan_controller_*`, `multiwan_intelligence.py`, `wan_autonomous_healing.py`, `wifi_rf_optimizer.py`, `zyxel_wifi.py`, `network_auto.py`, `port_intelligence.py`; catalog marks Starlink/Teltonika **SUPPORTED_RO** |
| **Missing / placeholder** | Explicitly **does not** overwrite Multi-WAN V10 / MikroTik routing; Wi-Fi RF is **advisory only** (never auto-apply); autonomous healing is diagnose/plan under gates, not free failover |
| **Key tests** | `test_wan_*.py`, `test_wan_autonomous_pipeline.py`, `test_m27_wan_healing.py`, `test_chaos_wan.py`, `test_m13_m14_network_smarthome.py` |
| **Duplication risk** | **High** — many WAN modules (`wan_*`, `multiwan_*`, `network_auto`) with overlapping diagnose/recover surfaces |
| **Maturity** | Observation/healing foundations: `partial`–`solid`; true autonomous optimization: intentionally constrained |

---

### FR-08 Digital Twin (desired_state, simulation, change_impact)

| | |
|--|--|
| **Primary modules** | `digital_twin.py`, `desired_state.py` (RouterOS service-field compliance), `change_impact.py`, `infrastructure_simulation.py`, `fibaro_twin.py`, `config_drift.py` |
| **Missing / placeholder** | Twin is **enrollment + topology projection**, authority=`none`; `simulate_twin_change` wraps change_impact only; desired_state limited to service enablement fields (not full config twin); broad sandbox sims in `infrastructure_simulation` are hermetic |
| **Key tests** | `test_digital_twin.py`, `test_desired_state.py`, `test_change_impact.py`, chaos/simulation suites |
| **Duplication risk** | **Medium** — twin vs topology_graph vs fibaro_twin vs simulation change-impact |
| **Maturity** | `partial` (honest read-only twin; not a full digital twin platform) |

---

### FR-09 Continuous learning

| | |
|--|--|
| **Primary modules** | `continuous_learning.py` (feedback quarantine/route; **automatic_retraining=False**), `application/use_cases/knowledge_versioning.py` (versioned KB), `learning_quality.py`, `runbook_learning.py`, `training_pipeline.py` (small), `training_privacy.py`, `training_manifest_validator.py`, `incident_retrieval.py`, `knowledge_bridge.py`, `infrastructure_knowledge.py`, `ai_quality.py` |
| **Missing / placeholder** | No online model training authority; export requires human curation; retrieval is vocab/SQLite not vector RAG |
| **Key tests** | `test_knowledge_versioning.py`, `test_continuous_learning.py`, `test_learning_quality.py`, `test_runbook_learning.py`, `test_runtime_learning.py`, `test_training_*.py`, `test_incident_retrieval.py` |
| **Duplication risk** | **Medium** — knowledge_bridge / infrastructure_knowledge / runbook_learning / incident_retrieval |
| **Maturity** | Feedback restriction: `solid`; versioned KB: `partial`; ML loop: **stub/constrained** (`automatic_retraining=False`) |

---

### FR-10 Smart Home (Fibaro, Hue, etc.)

| | |
|--|--|
| **Primary modules** | `fibaro_health.py`, `fibaro_recovery.py`, `fibaro_restart_helper.py`, `fibaro_twin.py`, `smarthome_{dashboard,battery,integration_health,dependency_recovery}.py`, `netatmo_heating.py`, `hdhomerun_tv.py`; `application/use_cases/smart_home_capabilities.py`; discovery families include hue/nanoleaf/tapo/nuki; `smart_home_actuation_blocked` |
| **Missing / placeholder** | **Hue/Nanoleaf/Tapo/Nuki: capability matrix + health kind names — no dedicated live adapters** comparable to Fibaro; actuators forced disabled / RO; Homebridge optional (not in discovery catalog by default) |
| **Key tests** | `test_smart_home_capabilities.py`, `test_fibaro_*.py`, `test_m13_m14_network_smarthome.py`, discovery v238 asserts family list |
| **Duplication risk** | **Medium** — UI Smart Home section vs smarthome_* modules vs discovery families |
| **Maturity** | Fibaro: `partial`–`solid` RO; capability matrix: `partial`; Hue et al. adapters: **scaffold/stub** |

---

### FR-11 Self-healing control plane (watchdog, heartbeats, backup)

| | |
|--|--|
| **Primary modules** | `independent_watchdog.py` + `deploy/systemd/infraops-independent-watchdog.*` + `deploy/watchdog.example.json`; `ubuntu_self_heal_worker.py`; `worker_supervisor.py`; heartbeats via GP09 patterns; `scripts/sqlite_backup.py` + systemd backup units; `platform_reliability.py`, `nuc_control_plane.py` |
| **Missing / placeholder** | Watchdog modes observe/restart under config; self-heal budgets/cooldowns; not a full cluster control plane |
| **Key tests** | `test_independent_watchdog.py`, `test_watchdog_staging.py`, `test_gp09_watchdog_observation.py`, `test_gp09_worker_heartbeat.py`, `test_ubuntu_self_heal_worker.py`, `test_sqlite_backup*.py`, `test_staging_backup_restore.py` |
| **Duplication risk** | **Medium** — watchdog vs worker_supervisor vs ubuntu_self_heal vs full_auto_service/docker |
| **Maturity** | `partial`–`solid` for local control-plane resilience |

---

### FR-12 Personal AI assistant (`infrastructure_assistant`)

| | |
|--|--|
| **Primary modules** | `infrastructure_assistant.py` (`ground_answer`, confirmed/hypothesis/unknown claims); `application/use_cases/daily_briefing.py`; `nl_investigation.py`; upgrade route `/infrastructure-assistant`; related UX: Jarvis chat + overnight brief in `ux-overhaul.js`; also `personal_dashboard.py`, `personalized_awareness.py`, `personal_automation.py`, `voice_interface.py` |
| **Missing / placeholder** | Assistant partially bridged via `jarvis_ai_bridge` / hybrid globals; claims from injected inventory/incidents/telemetry; voice/personal_* are separate personalization tracks |
| **Key tests** | `test_infrastructure_assistant_v238.py`, `test_m17_personalized.py` |
| **Duplication risk** | **High** — Jarvis chat (`source/app.py` / runtime AI) vs `ground_answer` assistant vs nl_investigation workflows |
| **Maturity** | `scaffold`–`partial` (engine present; product wiring incomplete) |

---

### FR-13 Hybrid AI (`hybrid_ai_engine`, providers)

| | |
|--|--|
| **Primary modules** | `hybrid_ai_engine.py`, `architecture/ai_providers.py`, `adaptive_routing.py`, `runtime.py` (`resolver_ai`), `ai_backend_health.py`, `ai_quality.py`, `ai_power.py`, `local_ai_*`, `cloud_prompt_privacy.py`, `model_registry.py` |
| **Missing / placeholder** | **`AiInferenceProvider.recommend` stubs return hermetic placeholders** — real inference stays in `resolver_ai` transports; Hybrid Engine preferred via globals-injected `hybrid_advisory_report` (no package import in runtime); dual budget ledgers risk (`ai_cost` in app vs hybrid token usage) |
| **Key tests** | `test_hybrid_ai_engine_v238.py`, `test_hybrid_ai_providers.py`, `test_hybrid_ai_e2e_matrix.py`, `test_adaptive_routing.py`, `test_runtime_ai_transport.py`, `test_ai_*.py` |
| **Duplication risk** | **High** — engine vs adaptive_routing vs runtime inline selection vs provider stubs |
| **Maturity** | Transport/routing: `solid`; unified engine: **scaffold / partially stub** |

---

### FR-14 Release engineering (checksums, preflight, signing)

| | |
|--|--|
| **Primary modules** | `scripts/release_artifacts.py` (checksums → `deploy/release-checksums.json`; documents **git signed tags**, does not sign blobs); `m610_release_preflight.py`, `production_preflight.py`, `deployment_gates.py`, `deploy.py`, `deploy/manifest.json`, `deploy/install.sh`/`rollback.sh`; `test_signed_deploy.py` / release authorization scripts |
| **Missing / placeholder** | Version strings aligned to **2.38** on this branch; signing = operator git tags + allowedSignersFile, not in-repo cosign; upgrade sprawl increases release surface |
| **Key tests** | `test_phase39_release_engineering.py`, `test_m610_release_preflight.py`, `test_signed_deploy.py`, `test_release_authorization.py`, `test_final_release_candidate.py`, upgrade chain tests |
| **Duplication risk** | **High** among preflight scripts (`m610_*`, `production_preflight`, `deployment_gates`, `m610_deployment_readiness`) |
| **Maturity** | `partial`–`solid` for checksums/preflight; signing externalized |

---

### FR-15 Quality / acceptance (tests, Playwright)

| | |
|--|--|
| **Primary modules** | `tests/` (~363 `test_*.py`); workflows `resolver-tests.yml`, `staging-acceptance.yml`, `m610-security.yml`, `m69-stability.yml`; Playwright `test_final_release_candidate_playwright.py` + `requirements-ui-e2e.txt`; staging WireMock/Docker under `staging/` |
| **Missing / placeholder** | Playwright **opt-in** (`INFRAOPS_PLAYWRIGHT=1`); many “e2e” suites are hermetic unittest not browser; CI unittest discover is huge / slow |
| **Key tests** | Playwright RC suite; `test_deploy_recovery_acceptance.py`; phase20/21 worker e2e; viewport/UI contract tests; staging acceptance workflow |
| **Duplication risk** | **Medium** — overlapping phase/GP/final acceptance matrices |
| **Maturity** | Unit/hermetic: `solid`; browser e2e: `partial` (gated) |

---

## Stub / TODO / mock-only flags (explicit)

| Item | Status |
|------|--------|
| `architecture/ai_providers.py` `Local/CloudInferenceProvider.recommend` | **Hermetic stubs** |
| `hybrid_ai_engine.py` vs `runtime.resolver_ai` | Engine **bridged** via globals `hybrid_advisory_report`; provider recommend stubs remain |
| `continuous_learning.feedback_audit` → `automatic_retraining=False` | Learning loop **intentionally non-training** |
| Hue / Nanoleaf / Tapo / Nuki adapters | **Capability matrix + catalog/scaffold** (not full live adapters) |
| UI `DEVICE_CATALOG` | **Fallback only** — live discovery/topology preferred in Command Center |
| `scripts/ui_mock_server.py` / screenshot CSRF tokens | **Mock-only** (test tooling) |
| `ui/v233_extensions.py:200` | **TODO** preventive_diagnostics |
| Digital twin `authority: none` / `simulation_only` | Honest projection, not verified twin |
| Wi-Fi RF / Multi-WAN intel | Advisory; no auto-apply / no V10 overwrite |
| `pass` in `digital_twin` / `desired_state` / `admin_browser_auth` / `independent_watchdog` | Exception swallow / defensive — not feature stubs |

---

## Presentation-layer business-logic hotspots

1. **`ui/index.html`** — auth/CSRF client, routing, dashboard stats, incidents filter, settings composition (capacity/WAN/Fibaro/topology…), static device catalog, guided prompts.  
2. **`ui/modules/ux-overhaul.js`** — near-duplicate Command Center + catalog (drift risk).  
3. **`source/app.py`** — HTTP Handler, incidents/healing/budget, tool registry, Slovak agent policy (pre-flatten baseline).  
4. **`upgrades/upgrade-infraops-v23x.py`** — injects routes/auth/modules into flattened runtime (business wiring in upgrade scripts).  
5. **`resolver/presentation/`** — **not** the hotspot (thin); domain logic correctly lives in `resolver/*.py` but UI/upgrades bypass the presentation package.

---

## Upgrade script sprawl (`upgrades/`)

| Artifact | LOC (approx) | Role |
|----------|-------------:|------|
| v222–v234 | 64–414 each | Historical flatten/feature patches |
| v235 | ~444 | Mass module flatten (integrations, twin, capacity, RCA, …) |
| v236 | ~105 | Safety modules |
| v237 | ~503 | Write-path / ready |
| v238 | ~392 | Admin auth + discovery/assistant routes |
| cloudflare-read | ~138 | Side patch |
| **Total** | **~4336** | No shared upgrade SDK; each script re-implements flatten/once-patch |

**Risk:** New FR work often lands as **another upgrade file** rather than runtime-idempotent schema helpers → compounding sprawl and AST/string-match fragility.
