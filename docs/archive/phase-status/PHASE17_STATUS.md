# Phase XVII status — Final Verification Contract Regression Closure

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Audited HEAD:** `d79758c1714cfbc2ae3eec26df064b1ffa4bea30`  
**Repair tip:** `a64b29d5b6e148b3a1a3dfce2488173d08628a52` (close_incident structured evidence)  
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
| Phase XVII verification contract closure | **GO** (software; tip CI 13/13 on `4c19850`) |
| Phase XV/XVI safety (dict observations, fencing, gates) | **Preserved** |
| Merge / deploy / physical | **NO** |

## Coverage gates (unchanged)

- enrollment + worker diagnostics `--fail-under=95`
- readiness + contracts `--fail-under=70`
