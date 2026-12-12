# Phase XII status — Final Runtime Integrity

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Baseline (CI green 11/11):** `7ecaa49eb90430ea4fc5ff015ba20bec24832330`  
**Acceptance tip (CI green 13/13):** `c66c131b33c14ad7f5315b87d3a805b1aefa5b45`  
**Follow-up tip (CI green 13/13):** `268bf4b2f805b61200c9ae3368c1ac505719d3fc`  
**Feature freeze:** physical writes NO-GO · merge/deploy not executed  
**Updated:** 2026-12-09 Europe/Bratislava

## Closed this phase (software)

| ID | Item | Status |
|----|------|--------|
| Baseline CI | Tip `7ecaa49` terminal green 11/11 | Recorded |
| Tip CI | Tip `c66c131` terminal green 13/13 (incl. `v237-artifact-acceptance`) | Recorded |
| Follow-up CI | Tip `268bf4b` terminal green 13/13 (tests/docs/coverage) | Recorded |
| Tip `f5c6d0f` CI | Artifact job failed (root-owned secret); fixed on `c66c131` | Closed |
| PR12-AUD-001 | Emergency Stop must not mask readiness failures | Fixed |
| PR12-AUD-002/003 | Agent+executor required; exact `/proc` cmdline | Fixed |
| PR12-AUD-004 | Trusted artifact paths/owners/links + stable hash | Fixed |
| PR12-AUD-005 | Post-install process verification before success | Fixed (`process_identity` + collect specs) |
| PR12-AUD-006/012 | Mandatory artifact CI job; provenance classification | Fixed |
| Generated executor | No claim/finalize injection; real entrypoint | Fixed |
| PR12-AUD-009/010/011 | Durable markers, fencing, state compare, typed outcomes, independent verify | Fixed |
| PR12-AUD-014 | Executable multi-step (unenrolled) | Fixed |
| Enrollment lifecycle | Fail-closed; registries stay empty | Fixed |
| Workers/monitoring software | Sanitized failure logging + metrics assertions expanded | Fixed |
| NUC bootstrap docs | Inventory command; no REPLACE in example paths; `--signers` on apply | Fixed |
| App rollback matrix residuals | Covered by prior §14/§15 + process identity gate | Documented |
| Coverage aims (partial) | Global `--fail-under=70` retained; enrollment/worker ≥95% CI gate; readiness/contracts tracked | Partial |

## Intentional NO-GO

| Item | Status |
|------|--------|
| `PRODUCTION_ROLLBACK_ADAPTERS` / `PRODUCTION_MULTI_STEP_PLANS` | Empty |
| Automatic recovery / Mode 1 | NO-GO |
| Physical MikroTik / Malachov writes | NO-GO |
| Operator NUC install / merge / deploy | Not executed |
| 72h soak | Procedure only (Phase XI); not run |
| Live Jira / vendor E2E / UI polish | Deferred (stubs ≠ done) |

## Remaining gaps

| Gap | Notes |
|-----|-------|
| Repo-wide coverage ≥85% | Not met; CI global gate stays 70 |
| Readiness/contracts ≥85% | Progress tracked (~75% on focused runs); not yet a hard 85 gate |
| NUC live process/os-release evidence | Operator |
| Registry enrollment | Requires acceptance + manual enroll |
| Physical adapter lab proof | External |

## Skipped tests investigated

| Test | Reason | Action |
|------|--------|--------|
| `test_v237_production_artifact_acceptance` runtime | Missing `/run/secrets` `/data` | Mandatory CI job prepares readable fixtures + `INFRAOPS_REQUIRE_ARTIFACT_CI=1` |
| `test_long_soak` | Opt-in env | Keep; not fabricated |
| `test_dns_zone_sync_review` | Optional dnspython | Keep |
| `test_production_device_adapters` fcntl | Non-Linux | Keep |

## Decisions

| Decision | Result |
|----------|--------|
| Software runtime integrity (code + tip CI) | **CONDITIONAL GO** at `c66c131` |
| Auto-recovery Mode 1 | **NO_GO** (empty registries) |
| Merge / deploy / physical | **NO** |
