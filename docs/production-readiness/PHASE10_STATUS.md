# Phase X status — V2.37 production readiness

**Branch:** `fix/bug-201-202-forward-quarantine`  
**PR:** https://github.com/markMaly/infraops-ai/pull/3  
**Audited start HEAD:** `2685f9c5071bf75a4978ecbb8d782026ce4bcbaf`  
**Phase X tip (gates):** `2b3164d0f074fe2cf84aa0db74b6c08ea1072f19` — **CI terminal green** (11 checks; runs 48250791249 / 48250791390 / 48250791455 / 48250791393)  
**Release target:** V2.37  
**Permanent staging:** NOT REQUIRED (GitHub Actions isolation retained)  
**Production deploy / merge to main:** NOT executed  

## Phase IX findings disposition

| ID | Finding | Disposition |
|----|---------|-------------|
| PX-SIG-001 | `verify_signature(...) or True` PASSed on False | **Fixed** — exact `is True` required |
| PX-CLI-001 | Preflight CLI omitted real signature verifier | **Fixed** — `--signers` wires `verify_signed_revision` |
| PX-PRD-001 | `NOT_CONFIGURED` allowed production GO | **Fixed** — scope mandatory checks |
| PX-LED-001 | Missing V2.37 safety ledger / recreate history | **Fixed** — version-aware schema admission + partial-ledger refuse |
| PX-STOP-001 | Soft Emergency Stop / silent clear | **Fixed** — exact bool load; missing/invalid engages stop |

## Implemented this phase

| Item | Status | Evidence |
|------|--------|----------|
| Signature verifier fail-closed | Done | `m610_deployment_readiness._require_signature` + tests |
| Preflight CLI signature + exit codes | Done | `--signers` + `verify_signers_file`; exit 0 only on GO |
| Production readiness scopes | Done | `production` / `software_install` / `post_install` / `recovery_execution` / `diagnostic` |
| Install vs execution stop split | Done | Engaged stop OK only for software install/post_install; production requires clear |
| Schema migration admission | Done | `scripts/schema_migration_admission.py` — pre-2.37 missing ledgers admit verified copy migration |
| V2.37 ledger contract | Done | Already-on-2.37 missing ledgers NO_GO; live DB never auto-recreated |
| Strict Emergency Stop | Done | `_resolver_settings_from_row`; unknown stop blocks ready |
| Generated artifact AST + runtime | Done | `test_v237_artifact_ast_runtime.py` |
| Claim/finalize uncertainty | Done | `dispatched=` finalize contract |
| Unified deployment gates | Done | `scripts/deployment_gates.py` |
| Deploy rollback fixtures | Retained | `test_m610_rollback_validation.py` (isolated temp files) |
| Release auth hardening | Done | 7-day expiry + future timestamp reject |
| Host compatibility (24.04/NUC) | Done | Exact Linux + kernel ≥6 + Python ≥3.11; empty OS soft-pass removed |
| Adapter software | Partial | Fail-closed stubs retained; physical capabilities assert no automatic_replay |
| Automatic recovery / multi-step | **NO-GO** | Empty production registries by policy |
| Coverage ≥85%/95% | Open | CI `--fail-under=70` retained; critical-path tests expanded |
| Monitoring/Jira/workers | Partial | Existing CI/staging paths; no new physical proof |

## Decisions

| Decision | Result |
|----------|--------|
| Software install readiness (gates) | Continuing — code fixed; operator still must authorize SHA |
| Automatic recovery Mode 1 | **NO-GO** |
| Merge / production deploy | **NO** |
| Permanent staging VM | **NOT REQUIRED** |
