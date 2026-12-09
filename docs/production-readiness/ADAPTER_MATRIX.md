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

Phase XI/XII note: fail-closed stubs and empty production rollback/multi-step registries remain intentional. Stub presence is not adapter completion.

Software rollback contracts for systemd / Docker / reversible app-config exist in `resolver/software_rollback_contracts.py` (unenrolled). Enrollment lifecycle (`resolver/enrollment_lifecycle.py`) evaluates acceptance artifacts but **never** mutates registries. `PRODUCTION_ROLLBACK_ADAPTERS` / `PRODUCTION_MULTI_STEP_PLANS` stay `{}` until acceptance + manual enrollment.

Worker monitoring metrics remain sanitized (no secret/exception leakage). Live MikroTik / QNAP / Malachov writes stay NO-GO.
