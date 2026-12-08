# Production readiness master tracker

Branch: `fix/bug-201-202-forward-quarantine`  
Audited baseline: `40e9c0854c986e5fdbb0ce73a70c5f2f0421ee63`  
Current RC HEAD: see latest commit on branch (documentation commits must not embed their own SHA)  
Updated: 2026-12-08

| Milestone | Task ID | Priority | Description | Implementation | Tests | Acceptance | Changed files | Commit SHA | CI | Dependencies | Blockers | Next action |
|-----------|---------|----------|-------------|----------------|-------|------------|---------------|------------|----|--------------|----------|-------------|
| GP1.4.2 | PR-AUD-001 | P0 | Relational DNS release ledger validation | Done | Done | Lab drill pending | `dns_operator_release.py`, tests | `7f02333` | Pending | — | Live operator drill | Verify CI |
| GP1.4.2 | PR-AUD-002 | P0 | Active reservation always blocks; conflict detection | Done | Done | Lab drill pending | `dns_peer_protection.py`, `dns_recovery_acceptance.py` | `7f02333` | Pending | PR-AUD-001 | — | Verify CI |
| GP1.4.2 | PR-AUD-003 | P0 | Lab vs production release authority; live verify gate | Done | Done | Production NO-GO | `dns_operator_release.py`, `reconciliation_cli.py` | `7f02333` | Pending | Auth enrollment | Live DNS verify | Keep lab-scoped CLI |
| GP1.3 | PR-AUD-004 | P1 | Signed DR attestation; digest markers insufficient | Done | Done | Staging attest dir | `cross_site_dr.py`, tests | `71da559` | Pending | Signer enrollment | Live Malachov | Configure attest dir |
| GP1.2 | PR-AUD-005 | P1 | AI backend health schema + monotonic persistence | Done | Done | Staging enable | `ai_backend_health.py`, tests | `8b296cc` | Pending | Local AI URL | Cloud inference | Enable flag in staging |
| GP1.2 | PR-AUD-006 | P1 | Collector protected config entrypoint | Done | Done | Staging | `m69_collect_once.py`, tests | `8b296cc` | Pending | — | — | Verify CI |
| GP1.2 | PR-AUD-007 | P1 | Host metrics in collector health | Partial | Partial | Staging | `m69_resource_monitor.py`, `m69_collect_once.py` | `8b296cc` | Pending | Linux host | Windows statvfs N/A | Expand alert rules |
| GP1.0 | PR-AUD-008 | P1 | Tracker / acceptance matrix update | Done | N/A | N/A | `docs/production-readiness/*` | docs-followup | Pending | — | — | Keep current |
| GP1.0 | AUTH-INV | P0 | Unified write-path inventory + gate helper | Done | Done | N/A | `recovery_authority.py`, tests | `91e0893` | Pending | Adapters | Wire into every executor | Expand integration |
| GP1.3 | RB-LAB | P1 | Isolated lab rollback/multi-step contracts | Done | Done | Not production | `recovery_authority.py` | `91e0893` | Pending | Acceptance | Keep PRODUCTION_* empty | Lab enrollment process |
| GP1.4.3 | UBUNTU-1 | P1 | Ubuntu network/systemd/self-heal/reboot contracts | Done | Done | NO-GO writes | `ubuntu_host_adapter.py`, tests | `8b5bbfd` | Pending | Host probes | Physical reboot acceptance | Keep writes disabled |
| GP1.0 | STOP-1 | P1 | Emergency Stop blocks inventoried production write paths | Done | Done | N/A | `test_emergency_stop_write_paths.py` | `8b5bbfd` | Pending | AUTH-INV | Resume must not auto-clear | Expand live stop matrix |
| GP1.0 | STAGE-1 | P1 | Reproducible staging compose harness | Done | N/A | Staging only | `staging/*` | `8b5bbfd` | Pending | Docker | Live DNS mocks optional | Run acceptance automation |
| Docs | ADAPT-1 | P1 | Write-adapter acceptance matrix | Done | N/A | N/A | `ADAPTER_ACCEPTANCE_MATRIX.md` | `8b5bbfd` | Pending | — | — | Keep current |
| GP1.4.1 | MT-PHYS | Blocker | Live MikroTik PoE/port apply | Intentional stubs | Done | NO-GO | — | — | — | Lab CRS328 | Physical acceptance | Lab only |
| GP1.3 | RB-REG | Blocker | `PRODUCTION_ROLLBACK_ADAPTERS` empty | Intentional | Done | NO-GO | — | — | — | Lab contracts | Physical acceptance | Keep empty |
| GP1.4.10 | MAL-W | Blocker | Malachov remote writes | Observation-only | Done | NO-GO | — | — | — | Write authority | Physical acceptance | Keep NO-GO |

## Decision snapshot

- Software release candidate work continues on PR #3 only.
- Production physical writes remain **NO-GO**.
- DNS global quarantine clears only via relationally validated authorized release; active reservations always block.
- DR digest markers alone never establish verified readiness.
- AI `model_available` is not inference health.
- Lab rollback/multi-step contracts exist but production registries stay empty until acceptance evidence.
