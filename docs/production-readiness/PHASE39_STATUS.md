# Phase XXXIX — Final release engineering & production activation

**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3)  
**Prior CI-green base:** `e6cca2ffc8b43bcb16379877cd9f7a0e0e2c12f8`  
**Freeze:** no merge · no NUC · no physical · `PRODUCTION_*` empty

## Delivered

| Gate | Artifact |
|------|----------|
| P0.1 Release artifacts | `scripts/release_artifacts.py`, `deploy/release-checksums.json`, pinned `requirements-integrations.lock.txt` |
| P0.2 One-click deploy | `deploy/install.sh` → `scripts/deploy.py --apply` only (no standalone preflight step) |
| P0.3 Production config | `deploy/production.config.example.json` |
| P0.4 Unified preflight | Validators in `production_preflight.py`; admission via `deploy.run_unified_preflight` / `admit_preflight_for_install`; `last-preflight.json` history |
| P0.5 Shadow acceptance | `scripts/shadow_acceptance.py` |
| P0.6 Activation matrix | `deploy/adapter_activation_matrix.json` |
| P0.7 Runbook + checklist | `PRODUCTION_RUNBOOK.md`, `DEPLOYMENT_CHECKLIST.md` |
| Closure P0 | Signed exact-SHA auth is confirmation (no default interactive re-type); optional `--require-interactive-confirm`; shared `apply_authorized_plan` for manual + `auto_deploy`; crash-safe `ApplyLock`; systemd unattended path |

## Architecture

- **One entrypoint:** `deploy/install.sh` → `scripts/deploy.py --apply`
- **Shared mutate path:** `apply_authorized_plan` (manual + auto)
- **Confirmation:** release authorization binds exact candidate SHA; interactive typing is optional
- **Locks:** `$state_path.lock` directory mutex; pending markers fail closed on interrupt

## Expected result

**READY_FOR_AUTHORIZED_PRODUCTION_DEPLOYMENT** once mandatory CI is green on the final tip — still subject to freeze lift, branch-protection UI proof, and live credential/physical acceptance.
