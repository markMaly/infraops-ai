# InfraOps AI — Short deployment checklist

**Candidate SHA:** `________________` (40-char)  
**Release:** 2.37  
**Freeze lift authorized by:** `________________` **at:** `________________`

## Before touch

- [ ] Candidate matches CI-green tip (Resolver + Staging + Security + M6.9)
- [ ] `/root/infraops-deploy.json` filled from example
- [ ] `/root/infraops-production.config.json` filled (no invented secrets)
- [ ] `/etc/infraops/agent.env` private EnvironmentFile
- [ ] `/etc/infraops-allowed-signers` present
- [ ] Release authorization written for **exact** candidate (`software_install_only`)
- [ ] GitHub branch protection verified in UI (record outside app) — see `BRANCH_PROTECTION_REVIEW.md` (no silent bypass; API UNKNOWN ≠ PASS)
- [ ] Main post-merge CI honesty understood (`MAIN_POST_MERGE_HARDENING.md`) — PR-green ≠ main-ref unless tree-bound BUILD-003 + required `push:main` suites
- [ ] BUILD-003 signed external evidence verified (`--require-complete-gates`) when claiming release bind
- [ ] Backup capacity confirmed / existing agent recoverable plan understood

## Install (one entrypoint)

- [ ] `INFRAOPS_ALLOW_PRODUCTION_DEPLOY=1 bash deploy/install.sh "$CANDIDATE"`
- [ ] Unified preflight inside `deploy.py` admits (`GO` / authorized `GO_SOFTWARE_ONLY`)
- [ ] Signed exact-SHA authorization matches candidate (interactive `DEPLOY <sha>` only if `--require-interactive-confirm`)
- [ ] Apply lock released; no pending marker left behind (safe auto-recovery may clear pre-mutate interruptions)
- [ ] If pending shows `candidate_start_attempted`, do **not** auto-retry — manual reconcile only
- [ ] `last-preflight.json` recorded under deploy state dir
- [ ] `production_readiness.py --scope production` PASS for expected commit
- [ ] Hybrid AI advisory/WoL SLA = 1800s (assist only; mutation deadline unchanged)

## Activate

- [ ] Shadow mode (`INFRAOPS_OPERATING_MODE=shadow`) + `shadow_acceptance.py`
- [ ] Live shadow probes recorded per integration
- [ ] Per-adapter automatic resolving only after acceptance (`adapter_activation_matrix.json`)
- [ ] Confirm Starlink primary / Teltonika backup unchanged
- [ ] Confirm Technitium dual-disrupt still forbidden
- [ ] Emergency stop behavior verified (fail-closed)

## Rollback ready

- [ ] Know latest `$BACKUP_ID` under `/var/lib/infraops-deploy/backups`
- [ ] `bash deploy/rollback.sh "$BACKUP_ID"` tested in dry-run discussion / prior rehearsal
