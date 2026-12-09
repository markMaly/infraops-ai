# Phase XVII status — Final Verification Contract Regression Closure

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Audited HEAD:** `d79758c1714cfbc2ae3eec26df064b1ffa4bea30`  
**Repair tip:** `e7267d3b82eec3fbe1179153fa57afe7a2165a7f` (includes `a64b29d` close_incident fix)  
**Feature freeze:** no new features · no merge · no deploy · no physical  
**Updated:** 2026-12-09 Europe/Bratislava

## Defect

Staging `close_incident()` still required scalar `observed_state == "healthy"` after Phase XVI stored canonical **dict** observations (JSON). Scenario `I_jira_recurrence` failed with `invalid_verification` on close ack (CI job `148499023972`).

## Fix

- Parse durable `recovery_verification.observed_state` as structured evidence.
- Require `classification == "healthy"` and `healthy is True`.
- Reject legacy scalar `"healthy"` strings (no soft allowlist).
- Update closure ack fixtures + mandatory regression covering scalar rejection / structured ack.
- Audit: only staging close path compared DB `observed_state` to scalar `"healthy"`; acceptance already used dict classification.

## Decisions

| Gate | Decision |
|------|----------|
| Phase XVII verification contract closure | **CONDITIONAL GO** pending tip CI |
| Phase XV/XVI safety (dict observations, fencing, gates) | **Preserved** |
| Merge / deploy / physical | **NO** |

## Coverage gates (unchanged)

- enrollment + worker diagnostics `--fail-under=95`
- readiness + contracts `--fail-under=70`
