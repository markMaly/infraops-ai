# Phase VIII status — direct production NUC deployability

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Audited HEAD at start:** `2787de3be8a73610c16f770abae49a38dc3e70d3`  
**Candidate SHA:** tip of PR #3 (includes claim/finalize bridge + v2.37)  
**Prior green CI reference:** `12546b1` Resolver/Staging/Security/M6.9 PASS; tip CI must be re-verified after each push  
**Production automatic recovery:** NO-GO  
**Production observe-only long-term install:** not required  
**Physical writes:** blocked / unaccepted  
**Manifest latest:** `2.37` 

## Operator constraint honored

No permanent staging server/VM. Isolated acceptance remains in GitHub Actions and temporary local processes.

## Implemented this phase

| Item | Status | Evidence |
|------|--------|----------|
| Exact-SHA release authorization | Implemented | `scripts/release_authorization.py`, auto_deploy `--authorization` |
| Auto-deploy ignores unauthorized main tips | Implemented | `scripts/auto_deploy.py` + systemd unit flag |
| Deployment preflight can return GO with evidence | Implemented | `scripts/m610_deployment_readiness.py` |
| Post-deploy readiness beyond /health | Implemented | `scripts/production_readiness.py` |
| Package Phase VII authority into production upgrade | Implemented | `upgrades/upgrade-infraops-v236.py` + `v237`, manifest `2.37` |
| Refresh claim/finalize into flatten + `/ready` | Implemented | `upgrade-infraops-v237.py`; deploy calls `production_readiness` |
| Direct-to-NUC runbook | Implemented | `DEPLOYMENT_RUNBOOK.md` |
| CI isolation retained | Kept | staging-acceptance workflow (temporary compose) |

## Critical production runtime finding

Production installs flatten resolver modules into `app.py` / `executor.py` via upgrades.  
`production_device_adapters` calls `authorize_transport_write`, but **v2.35 did not embed `recovery_authority` / `execution_admission`**. Relative imports are stripped during flatten, so those names must exist in the flattened globals. v2.36 embeds them.

## Follow-up from production runtime audit

[Explore the repo…](6ec9a7c1-0946-47a9-b4eb-5a9398d416b6) confirmed packaging alone is insufficient: production `full_auto_*` → `production_*_write` never called `claim_execution` / `finalize_execution`.

| Gap | Fix |
|-----|-----|
| No claim/finalize on production write path | `production_device_adapters` now claims before SSH/helper write and finalizes after |
| Production reservation state is `claimed` | `claim_execution` accepts `admitted` **or** `claimed` |
| Fence lives in reservation history | Materialize `platform_fences` from history token when missing |
| Flattened import of authority | `_load_authorize_transport_write` / `_load_execution_admission` resolve package or globals |
| RouterOS fenced access enable | `routeros_access_repair` claim/finalize before CLI when fencing required |

## Still open (software)

- Full adapter completion matrix for every vendor listed in Phase VIII §15–18
- Production multi-step registry enrollment (still empty by policy until acceptance)
- UI completeness pass against live NUC config
- Measured coverage climb to 85%/95% targets
- 72h stability evidence (commands prepared; not fabricated)
- Operator-authorized production deploy execution (explicitly out of scope here)

## Decisions

| Decision | Result |
|----------|--------|
| Software deployable RC (with auth + preflight) | Continuing — prepare on PR #3 |
| Trigger production deployment now | NO |
| Merge to main | NO |
| Automatic physical recovery | NO-GO |
