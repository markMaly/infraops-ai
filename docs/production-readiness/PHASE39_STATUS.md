# Phase XXXIX — Final release engineering & production activation

**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3)  
**Base CI-green SHA:** `fc7143d5b10f84dbc3ba98c80da2265cd00159c3`  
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
| Auto-deploy path | `auto_deploy.py` uses the same unified preflight (no hardcoded `PREFLIGHT_PASSED`) |

## Architecture correction

Standalone manual preflight is **not** an operator step. All gates fold into the deploy entrypoint (auth, artifacts, host/config/deps, abort-before-mutate, apply lock, pending-marker recovery, start/verify via `install()`).

## Expected result

**READY_FOR_AUTHORIZED_PRODUCTION_DEPLOYMENT** once mandatory CI is green on the final tip — still subject to freeze lift, branch-protection UI proof, and live credential/physical acceptance.
