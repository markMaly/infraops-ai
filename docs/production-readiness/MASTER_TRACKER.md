# Production readiness master tracker

Branch: `fix/bug-201-202-forward-quarantine`  
Baseline HEAD before this continuation: `8623234a1d642c183ab54020fe8e927577b08eb2`  
Updated: 2026-12-08

| Milestone | Task ID | Priority | Description | Implementation | Tests | Acceptance | Changed files | Commit SHA | CI | Dependencies | Blockers | Next action |
|-----------|---------|----------|-------------|----------------|-------|------------|---------------|------------|----|--------------|----------|-------------|
| GP1.4.2 | DNS-REL-001 | P0 | Authorized DNS quarantine release with durable `dns_operator_release` | Done | Done | Lab drill pending | `resolver/dns_operator_release.py`, `dns_peer_protection.py`, `dns_recovery_acceptance.py`, `reconciliation_cli.py`, docs | TBD | Pending push | Forward release pattern | Live operator drill | Push + CI |
| GP1.2 | AI-JRN-001 | P0 | Validate `ai_backend` journal payloads at write time | Done | Done | N/A | `resolver/runtime.py`, tests | TBD | Pending push | Soak collector | — | Push + CI |
| GP1.2 | OBS-001 | P1 | Jira reopen/closure, orphaned reservation, executor stop, DNS release metrics | Done | Partial | Staging scrape | `scripts/m69_queue_monitor.py` | TBD | Pending push | Agent DB schemas | — | Add soak metric assertions |
| GP1.2 | COL-001 | P1 | Queue failure must not publish resource metrics as healthy | Done | Done | Staging | `scripts/m69_collect_once.py` | TBD | Pending push | M69 collector | Windows `statvfs` N/A | Push + CI |
| GP1.3 | DR-VER-001 | P1 | Wire optional DR attestation-dir artifact verifier into worker | Done | Done | Staging attest dir | `resolver/cross_site_dr.py` | TBD | Pending push | Enrollment | Live Malachov evidence | Configure attestation dir |
| GP1.2 | AI-HP-001 | P1 | Active local AI backend health probes | Done | Done | Staging enable | `resolver/ai_backend_health.py` | TBD | Pending push | Local AI URL | Cloud probe still unverified | Enable flag in staging |
| CI | CI-001 | P1 | Run resolver tests on `fix/**` pushes | Done | N/A | N/A | `.github/workflows/resolver-tests.yml` | TBD | Pending push | — | — | Push |
| Docs | DOC-001 | P2 | Production-readiness tracker pack | In progress | N/A | N/A | `docs/production-readiness/*` | TBD | Pending push | — | — | Keep current |
| GP1.4.1 | MT-PHYS | Blocker | Live MikroTik PoE/port apply | Intentional stubs | Done | NO-GO | — | — | — | Lab CRS328 | Physical acceptance | Lab only |
| GP1.3 | RB-REG | Blocker | `PRODUCTION_ROLLBACK_ADAPTERS` empty | Intentional | Done | NO-GO | — | — | — | Lab contracts | Physical acceptance | Keep empty |
| GP1.4.10 | MAL-W | Blocker | Malachov remote writes | Observation-only | Done | NO-GO | — | — | — | Write authority | Physical acceptance | Keep NO-GO |

## Decision snapshot

- Software release candidate work continues on PR #3 only.
- Production physical writes remain **NO-GO**.
- DNS global quarantine can now be cleared only via authorized consistent release; orphans stay blocked.
