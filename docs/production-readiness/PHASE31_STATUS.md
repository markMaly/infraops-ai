# Phase XXXI status — mandatory admission bind + authentic collectors

**Audited start HEAD:** `42a725e0e47d9598b85c22bd91b3a1b3fc2a94cd` (XXX software; tip was `475a1cf`)  
**Software tip:** _(pending push)_  
**CI-green tip:** _(pending)_  
**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3 only)  
**Release:** V2.37  
**Updated:** 2026-12-11 06:55 CET (Europe/Bratislava)  
**Freeze:** no merge · no NUC · no physical · `PRODUCTION_*` empty · no new PR/engine/phase adapter framework

## Mandate → evidence

| Audit | Requirement | Fix | Classification | Tests |
|-------|-------------|-----|----------------|-------|
| PR31-AUD-001 | WAN mutation enrollment mandatory | `wan_mutation_guard` requires enrollment DB + device/resource/release | Unit | `test_phase31_audits` aud001 |
| PR31-AUD-002 | Trusted WAN family (no substring invent) | `collect_wan_paths` family from enrollment only | Unit | aud002 |
| PR31-AUD-003 | Independent management connectivity | `management_source=independent_probe` required for healthy paths | Unit | aud003 |
| PR31-AUD-004 | Authentic DNS evidence (no expected→observed fill) | `collect_technitium_peer` rejects expected-only echo | Unit | aud004 |
| PR31-AUD-005 | Real QNAP auth collector | `collect_qnap(auth_probe=…)` via enrolled profile | Unit | aud005 |
| PR31-AUD-006 | Admission → execution bind | `admission_token` mint + worker/maintenance token match | Unit | aud006/007 |
| PR31-AUD-007 | Mode 1 planning/admitted/executing/verified | `continuous_worker_adapter_tick` `mode1` distinctions | Unit | aud006/007 |
| PR31-AUD-008 | Homebridge collector | `collect_homebridge` enrolled `health_url` only | Unit | aud008 |
| PR31-AUD-009 | CCR/WAN → CRS/Technitium/Zyxel/Grafana/Prom/QNAP-Plex/Pi/remaining | `run_real_adapter_collection` dispatch + maintenance verify wire | Unit + dispatch smoke | suite + prior |

## Source → runtime call paths

| Stage | Path |
|-------|------|
| WAN collect | `collect_wan_paths` → `wan_health` + enrollment.family + independent management probe |
| WAN admit | `wan_mutation_guard` → enroll → inventory family → lock → `admission_token` |
| DNS collect | `collect_technitium_peer` observed_a only (reject expected echo) |
| QNAP collect | `collect_qnap` auth_probe or session_contract |
| Homebridge | `collect_homebridge` enrolled health_url + http_get |
| Mode 1 tick | `continuous_worker_adapter_tick` planning/admitted/executing/verified; `authorize_mutation=False` |
| Maintenance | `production_maintenance_write` admission_token bind + independent verify |
| Zero-touch | `scripts/zero_touch_deploy.py` unchanged stages (prior AUD) |

## Local verification

```text
INFRAOPS_DEPLOYMENT=test python3 -m unittest \
  tests.test_phase31_audits tests.test_phase30_audits \
  tests.test_phase29_audits tests.test_phase28_audits \
  tests.test_phase27_audits -q
→ OK (36 tests)
```

## Tip CI evidence

_(filled after green push)_

## Remaining software blockers (not human-only)

1. Live MikroTik/Technitium/QNAP/Malachov physical writes remain blocked / NO-GO until acceptance.
2. `PRODUCTION_*` registries remain empty by design.
3. Homebridge still requires enrolled custom HTTP transport (no invented paths).
4. Generated-runtime / protocol acceptance expansion continues; live hardware acceptance separate.

## Decision

**CONDITIONAL GO** pending CI green on pushed tip (hermetic AUD-001..009 + collectors/Mode1/maintenance verify).  
**STOP** for human before merge / NUC / physical / registry fill.
