# V2.38.1 — Critical Runtime Architecture Remediation

**Status:** Hotfix in review — **not** production-ready from CI green alone.  
**Base:** `origin/main` after PR #19 (V2.38). **Do not mix** PR #23 / V2.39.  
**Exact image `sha256:f98a2ed9…`:** frozen — rebuild only with explicit later operator approval. Prefer **package remount**.

## What this release fixes

| Area | Change |
|------|--------|
| Import-time HTTP | `upgrade-infraops-v2381.py` restores indent so `ThreadingHTTPServer` stays under `__main__` (BUG-V238-PROD-001 root cause in generator) |
| Standalone backup | Folded PR #24 — `scripts/mikrotik_daily_backup.py` never `import app` |
| Package remount | `scripts/v2381_package_remount.py` + `resolver.bootstrap.agent_main` / `executor_main` |
| Operator Config SQLite | No `globals().get("DB")`; env DI + busy_timeout; trusted DB in prod |
| Socket ACL race | umask-before-bind + mode assert on propose.sock |
| CI gates | `scripts/v2381_architecture_gates.py` |
| Security profile tests | `tests/test_v2381_prod_profile_integration.py` |

## Operator constraints (unchanged)

- No auto-deploy of this branch
- Physical writes remain **off**
- Do **not** clear Emergency Stop from this workstream
- Remount image ships only after operator sign-off
- Namespace collision renames wait for `docs/v2381/namespace-audit.json` (FIX-97)

## Remount (after sign-off)

```bash
python3 -B scripts/v2381_package_remount.py --out /tmp/v2381-remount-ctx
# Review remount-manifest.json — exact_rebuild must be false
# docker build /tmp/v2381-remount-ctx   # only when authorized
```

## Upgrade chain

`2.38` → `upgrades/upgrade-infraops-v2381.py` → `2.38.1`

Does not rebuild Exact. Hosts still on frozen Exact can apply generator/remount paths separately after approval.
