# Phase XXXVII status — deep bug hunt & architecture integrity

**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3 only)  
**Updated:** 2026-12-12 10:00 CET (Europe/Bratislava)  
**Freeze:** no merge · no NUC · no physical · `PRODUCTION_*` empty · no new engine

## Tips

| Role | SHA |
|------|-----|
| Prior architecture CI-green | `fcbd9adb56b3f5910acefbc1f8271b745bcd04b5` |
| Prior fencing tip CI-green | `e069f65383519bf0a188db18bb8ff5d37fc38918` |
| Software tip (02130e5 matrix/multiprocess) | `02130e5f5930c8caff73069d48ca632647ca5d3a` |
| CI-green tip (prior) | `1d5b4585cab4164cdd5c957ad34b34be59c5446f` |
| XXXVIII follow-on | see `PHASE38_STATUS.md` |

## BUG outcomes (summary)

| ID | Severity | Status |
|----|----------|--------|
| BUG-XXXVII-001 | P0 | Fixed — removed `or True`; negative assertions added |
| BUG-XXXVII-002 | P0 | Fixed — evidence-based freeze + SafetyState; GitHub merge = UNKNOWN |
| BUG-XXXVII-003 | P0 | Fixed — repo-wide dependency graph + layer/cycle/wildcard gate |
| BUG-XXXVII-004 | P0 | Fixed — lifecycle owners bind to real callables |
| BUG-XXXVII-005 | P1 | Fixed — bootstrap rejects bad config; typed `ApplicationContainer` |
| BUG-XXXVII-006 | P1 | Accept for RC — persistence façade + gateway; flatten keeps canonical impl |
| BUG-XXXVII-007 | P1 | Accept for RC — incremental extraction; line count alone not a blocker |
| BUG-XXXVII-008 | P1 | Accept for RC — domain verification paths present; exceptions minimized |
| BUG-XXXVII-009 | P1 | Fixed — compatibility aliases use explicit exports |
| BUG-XXXVII-010 | P1 | Verified — no `__pycache__` in HEAD; grafana secret is staging placeholder |
| BUG-XXXVII-011 | P0 | Fixed in XXXVIII — portable lock, multiprocess + thread tests, legacy exclusion, crash reconcile |
| BUG-XXXVII-012 | P1 | Audited in XXXVIII — matrix + hermetic helpers labeled; prod path flattened+worker |

## Remaining production blockers

1. `resolver/runtime.py` still ~3.5k LOC (incremental extraction only).  
2. `software_rollback_contracts.py` still ~2.5k LOC.  
3. Documented temporary layer/cycle exceptions remain.  
4. GitHub merge protection must be verified outside the app.  
5. Physical / NUC / registry fill / merge still NO-GO.

## Decision

**CONDITIONAL GO** for hermetic XXXVII P0 correctness fixes.  
**STOP** before merge / NUC / physical / registry fill.  
See Phase XXXVIII for software RC packaging and release decision.
