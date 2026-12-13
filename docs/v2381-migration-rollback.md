# V2.38.1 — Migration / rollback (software only)

**Physical writes:** off. **Emergency Stop:** do not clear from this procedure.  
**Exact `f98a2ed9`:** do not rebuild unless separately authorized. Prefer package remount.

## Forward (2.38 → 2.38.1)

1. Ensure release authorization is `software_install_only`, `physical_writes=false`.
2. Deploy applies `upgrades/upgrade-infraops-v2381.py` via `deploy/manifest.json` route.
3. Optionally materialize remount context: `python3 -B scripts/v2381_package_remount.py --out <ctx>` — build/promote only after operator sign-off.
4. MikroTik backup: use folded standalone CLI (`scripts/run_mikrotik_daily_backup.sh`); never `import app` on frozen Exact.

## Rollback

1. Engage / confirm Emergency Stop (do not clear).
2. Restore previous runtime configs via deploy rollback helpers (`restore_runtime_configs`).
3. Revert to previous managed image tag / pre-v2381 preserve tag if enrolled.
4. App rollback ≠ device rollback — no physical undo from this lane.

## Negative checks after install

- `python -c 'import app'` must not bind HTTP on remount/generated 2.38.1 agents.
- `/health` alone is not GO.
- Mutation paths reject unauthenticated callers; E-Stop blocks executor write RPCs.
