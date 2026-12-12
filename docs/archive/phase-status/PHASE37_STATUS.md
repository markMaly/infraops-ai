# Phase XXXVII status — deep bug hunt & architecture integrity

**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3 only)  
**Updated:** 2026-12-12 10:16 CET (Europe/Bratislava)  
**Freeze:** no merge · no NUC · no physical · `PRODUCTION_*` empty · no new engine

## Tips

| Role | SHA |
|------|-----|
| Prior architecture CI-green | `fcbd9adb56b3f5910acefbc1f8271b745bcd04b5` |
| Prior fencing tip CI-green | `e069f65383519bf0a188db18bb8ff5d37fc38918` |
| Prior CI-green tip | `abf9d3f89047fabfb1298b16f04865ca0e830670` |
| Software tip (monolith/TOCTOU) | `63d25c737b80949eda34b88424d0bb8d4b148d19` |
| CI-green tip (hashlib fix) | `1fbccb975af760d6c55eb47c559c0553ee09e195` |
| XXXVIII follow-on | see `PHASE38_STATUS.md` |

## BUG outcomes (summary)

| ID | Severity | Status |
|----|----------|--------|
| BUG-XXXVII-001 | P0 | Fixed — removed `or True`; negative assertions added |
| BUG-XXXVII-002 | P0 | Fixed — evidence-based freeze + SafetyState; GitHub merge = UNKNOWN |
| BUG-XXXVII-003 | P0 | Fixed — repo-wide dependency graph + layer/cycle/wildcard gate |
| BUG-XXXVII-004 | P0 | Fixed — lifecycle owners bind to real callables |
| BUG-XXXVII-005 | P1 | Fixed — bootstrap rejects bad config; typed `ApplicationContainer` |
| BUG-XXXVII-006 | P1 | Fixed — DNS reservation + schema facades; flatten-safe inline twin |
| BUG-XXXVII-007 | P1 | Partial — package twins (`runtime_forward_resume`, `runtime_schemas`, supervision, health); embed body retained (flattened app constraint) |
| BUG-XXXVII-008 | P1 | Fixed — `software_rollback_planning.py` extracted; contracts own execute/promote; v237 loads planning first |
| BUG-XXXVII-009 | P1 | Fixed — compatibility aliases use explicit exports |
| BUG-XXXVII-010 | P1 | Verified — no `__pycache__` in HEAD; grafana secret is staging placeholder |
| BUG-XXXVII-011 | P0 | Fixed — DNS + execution-claim IMMEDIATE/CAS/flock; portable locks in XXXVIII; audit in `SQLITE_TOCTOU_AUDIT.md` |
| BUG-XXXVII-012 | P1 | Fixed — expanded `RUNTIME_INTEGRATION_MATRIX.md` (+ XXXVIII hermetic labels) |

## Remaining production blockers (out of XXXVII hermetic scope)

1. `resolver/runtime.py` embed body still ~3.5k LOC (cannot thin-import without breaking flattened `app.py`).  
2. Documented temporary layer/cycle exceptions remain.  
3. GitHub merge protection must be verified outside the app.  
4. Physical / NUC / registry fill / merge still NO-GO.

## Decision

**CONDITIONAL GO** for hermetic XXXVII integrity work on PR #3.  
**STOP** before merge / NUC / physical / registry fill.  
See Phase XXXVIII for software RC packaging and release decision.
