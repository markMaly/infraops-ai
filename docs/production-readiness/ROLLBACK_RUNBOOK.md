# Rollback runbook

## Software / deployment rollback

Phase XVIII: application rollback ≠ recovery-adapter rollback. Preserve authoritative recovery history.

1. Assert Emergency Stop on executor host (exact boolean True; unknown/invalid must remain engaged). Do **not** auto-clear stop.
2. Mask writer units per `docs/operator-quarantine-release.md`.
3. Inspect `/var/lib/infraops-deploy/state.json.pending` and recorded backup directory before any restore.
4. Restore verified pre-upgrade SQLite snapshot + executor ledgers from backup manifest only when DB compatibility is proven.
5. Never blindly overwrite newer safety ledgers with older snapshots when execution claims are unresolved.
6. Redeploy previous signed candidate only after artifact digest + process identity checks.
7. Re-run `production_readiness.py`; retain quarantine where execution state is uncertain.
8. Do not auto-replay historical dispatches after restore.

## Recovery operation rollback

- Production rollback adapters remain empty (`PRODUCTION_ROLLBACK_ADAPTERS={}`).
- Phase XXI AUD-008: Mode 1 automatic rollback stays **NO-GO** until trusted runtime registration of accepted isolated contracts (no source edit to enable).
- Do not invent platform rollback. Use observe-only escalation + operator procedure.
- Forward/DNS quarantine release never authorizes replay of prior writes.

## Database restore anti-replay

- Preserve fencing tokens, reservation history, Jira outbox, Emergency Stop, and sequence high-water marks.
- After restore, treat unknown Emergency Stop as engaged.
