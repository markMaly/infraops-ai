# Phase XXIX status — production adapters + WAN/Technitium worker guards

**Audited start HEAD:** `fdbecd846a728bde3ac6bb1ecf34a711d4d291a1` (preserve XXVII/XXVIII)  
**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3 only)  
**Release:** V2.37  
**Updated:** 2026-12-10 21:40 CET (Europe/Bratislava)  
**Freeze:** no merge · no NUC · no physical · `PRODUCTION_*` empty · no parallel engine / new PR

## Mandate → evidence

| Item | Requirement | Fix | Classification | Tests |
|------|-------------|-----|----------------|-------|
| PR29 WAN | Unknown target / empty healthy / text family / caller disruptive / conflicts / weak mgmt fail-closed | `wan_mutation_guard` rewrite | Unit | `test_phase29_audits` |
| PR29 Technitium | Durable lock+fence; live UDP/TCP probe; no caller enrollment/lock tokens; no zone wipe | `technitium_redundancy_guard` + SQLite lock | Unit | concurrent lock tests |
| P0 adapters | CCR2004 / Starlink / Teltonika / Technitium into worker | `phase29_worker_adapters` diagnostics | Unit | diagnostics + tick |
| P1+ | CRS / Zyxel / Grafana / QNAP / Plex / Pi / Homebridge + Cloudflare / Fibaro / Malachov | worker order + capability discovery | Unit | capability statuses |
| Mode 1 E2E | Continuous worker schedule + guard admission | `continuous_worker_adapter_tick` + mode1 `integrate_adapters` | Unit | mode1 e2e |
| Wiring | Existing enrollment/fencing/claims surfaces only | RUNTIME_WIRING_MATRIX | Docs | matrices |

## Local verification

```text
INFRAOPS_DEPLOYMENT=test python3 -m unittest \
  tests.test_phase29_audits tests.test_phase28_audits tests.test_phase27_audits \
  tests.test_phase21_adapter_priority -q
→ OK
adapter_priority + phase29_worker_adapters coverage ≥85% combined
```

## Tip CI evidence

Pending after push — fill when CI green on this tip.

## Remaining software blockers (not human-only)

1. Live Technitium/MikroTik/QNAP/Malachov writes remain blocked by design.
2. Physical acceptance / NUC install not executed.
3. Global statement coverage climb toward mandate ≥85% (CI gate remains 70%).

## Decision

**CONDITIONAL GO** pending tip CI green on PR #3.  
**STOP** for human before merge / NUC / physical / registry fill.
