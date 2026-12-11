# Adapter matrix

| Adapter | Discovery/Monitor | Recovery candidate | Production write | Independent verify | Acceptance |
|---------|-------------------|--------------------|------------------|--------------------|------------|
| MikroTik RouterOS | Done (read) | PoE/port candidates + fail-closed stubs | NO-GO | Partial | Lab CRS328 required |
| Technitium DNS | Done (probes/fleet) | Start-only candidate | NO-GO until transport enrollment | Consistent unauthenticated path + release CLI | Lab replicas required |
| Ubuntu/systemd | Host metrics GP1.4.3.x | Fenced service start contracts | Enrollment gated | Application health required | Staging soak |
| Docker | Done | Fenced start/restart contracts | Enrollment gated | Application health required | Staging |
| Prometheus/Grafana/Alloy | Done | Monitoring forward recovery | Enrollment gated | Independent probes | Staging |
| QNAP | Probe/auth partial | Maintenance helper candidate | NO-GO | Checker not supplied | Firmware acceptance |
| Plex | Helper candidate | Start-only QPKG helper | NO-GO | machine_identifier gate | Live NAS acceptance |
| Cloudflare Tunnel | Done | cloudflared recovery | Enrollment gated | Public endpoint verify | Staging |
| Zyxel NWA210AX | Advisory | PoE via MikroTik topology only | NO-GO unknown AP | Actionable collection required | Lab |
| Starlink/Teltonika/Multi-WAN | Advisory + probes | Controller helper candidate | NO-GO | Independent probes | Lab |
| Fibaro/Smart Home | Health adapters | Noncritical QA helper | Safety-blocked actions | Checker not supplied | Lab |
| Malachov remote | HMAC observations | Writes disabled | NO-GO | Anti-replay ingest | Write authority absent |

Phase XI–XIV note: fail-closed stubs and empty production rollback/multi-step registries remain intentional. Stub presence is not adapter completion.

Phase XIV: systemd/Docker/config software contracts now use mandatory durable ledgers, authoritative fencing, typed mutation results, and recovery-vs-rollback-exercise modes (`resolver/software_rollback_contracts.py`, `resolver/software_recovery_ledger.py`). Isolated enrollment store can enroll exact accepted ops without touching `PRODUCTION_*` registries.

Phase XV: independent verifier observations (not transport copies), authoritative ledger transitions, release_commit_sha vs artifact_sha256, revocation history, canonical multi-step digests, runtime enrollment enforcement, and ProductionSystemd/Docker transports (argv-only). Live MikroTik / QNAP / Malachov writes stay NO-GO.

Phase XVII–XVIII: staging close ack consumes structured verification dicts **and** consistent execution claim/journal terminals; tip `4c19850` baseline CI green. Production write column remains **NO-GO** / enrollment-gated; empty `PRODUCTION_*` registries intentional. Stubs are not completed adapters. NUC deploy commands prepared only — not executed.

Phase XXI: hermetic generated-runtime continuous worker (AUD-007) proves enrolled systemd start via dual OS processes in CI. Post-mutation verifying claim + verified-only write success. Mode 1 software rollback via enrollment registration (AUD-008) — `PRODUCTION_*` stay empty. Adapter priority inventory (`resolver/adapter_priority.py`) orders systemd→Docker→Technitium→Grafana/Prom→CF tunnel→MikroTik using **existing** RPCs/APIs only; physical writes stay blocked / NO-GO; no invented endpoints. Live Technitium/Ubuntu/Docker production writes remain enrollment-gated / NO-GO until operator acceptance.

Phase XXIII: inventory extended to QNAP, Plex, Zyxel, Starlink, Teltonika, Homebridge, Raspberry Pi, Fibaro, Malachov — still existing APIs/helpers only; physical writes **NO-GO**; `PRODUCTION_*` empty. Hermetic UDP+TCP DNS peer verify + external HTTP app recovery live in `resolver/phase23_*` without mutating Technitium/production DNS.

Phase XXIV: software HTTP external-app contract (`http-external-app-start`) executes through Mode 1 / software rollback contracts with authoritative fencing and execution claims. DNS multi-step detects failed peer, restores, verifies UDP+TCP, then recovers app via claims (no parallel mutation ledger). Physical adapters remain blocked / NO-GO.

Phase XXV: production helpers refuse authority seeding; DNS recovery uses service stop/start; HTTP rollback uses `POST /rollback`; multi-step finalizes claims with independent verification evidence; Emergency Stop and exact fence owner are mandatory on production-capable paths. Physical adapters remain blocked / NO-GO; `PRODUCTION_*` empty.

Phase XXVII: topology-aware P0–P6 priority (`adapter_priority.py`) with PRIORITY-marker switches, WAN/CCR P0, secondary service order inside levels, last-healthy-WAN + dual-Technitium disruptive guards; scheduler correlates topology ranks without changing enrollment. Physical adapters remain blocked / NO-GO; `PRODUCTION_*` empty.

Phase XXX: real collectors via `production_adapter_runtime` (RouterOS REST bundle parse, `wan_health`, Technitium peer identity/address/UDP+TCP, qnap_session, plex/QNAP dependency, zyxel/fibaro/malachov/raspberry_pi snapshots). Capability discovery requires configured resource + identity + auth + reachability + operation evidence (never inventory-alone ok). WAN/Technitium admission binds enrollment/inventory/locks; continuous worker may hand off to `execute_supported_software_adapter` without planner mutation authority. Physical writes remain NO-GO; `PRODUCTION_*` empty.

Phase XXXI: WAN enrollment mandatory; family from enrollment only (no substring); independent management probe; DNS rejects expected→observed echo; QNAP auth_probe collector; Homebridge enrolled health_url; admission_token binds execution/maintenance; Mode 1 planning/admitted/executing/verified distinctions. Physical writes remain NO-GO; `PRODUCTION_*` empty.

Phase XXXII: Technitium autonomous recovery 21-step + safety (`technitium_autonomous_recovery`); registered `technitium-enrolled-start` software contract (not PRODUCTION_*); durable lock release; operating mode rename Autonomous/Automatic/Monitoring Only; durable reservation lifecycle snapshot; deploy readiness checklist. Physical writes remain NO-GO; `PRODUCTION_*` empty.

| Operator asset | Monitor | Auth | Diagnostics | Recovery transport | Indep. verify | Rollback | Runtime | UI | Live accept |
|----------------|---------|------|-------------|--------------------|---------------|----------|---------|----|-------------|
| MikroTik CCR2004 / CRS310 / CRS328 | Partial | Enrollment | Partial | Fail-closed stubs | Partial | Lab only | Wired stubs | Partial | **Required** |
| Technitium DNS1/DNS2 | Yes | Lab | Yes | Start + release | Structured | Lab | Wired | Partial | Lab then prod |
| Ubuntu/Systemd | Yes | Host | Contract | Fenced start | Application | Software contracts | Wired | Partial | Staging soak |
| Docker | Yes | Helper | Yes | Fenced start | Application | Software contracts | Wired | Partial | Staging |
| Grafana / Prometheus | Yes | Local | Watchdog | Enrolled start | Probes | Lab/software | Wired | Yes | Staging |
| QNAP / Plex | Partial | TBD | Partial | Helper candidate | Partial | NO | Partial | Partial | **Required** |
| Cloudflare Tunnel | Yes | Docker | Partial | Start | Public probe | Lab | Wired | Partial | Staging |
| Zyxel NWA210AX v2 | Advisory | TBD | Partial | Topology PoE only | Collection | NO | Partial | Partial | Lab |
| Starlink / Teltonika 5G | Advisory | Indep. WAN | Partial | Helper candidate | Probes | NO | Partial | Partial | Lab |
| Fibaro HC3 / Homebridge | Partial | TBD | Partial | Restricted | Checker TBD | NO | Partial | Partial | Lab |
| Raspberry Pi / custom APIs | Partial | Varies | Partial | Varies | Varies | NO | Partial | Partial | Per API |
| Malachov remote | HMAC observe | HMAC | Yes | Writes disabled | Anti-replay | NO | Observe only | Partial | Write authority absent |
