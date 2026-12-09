# Rollback runbook

## Software / deployment rollback

1. Assert Emergency Stop on executor host (exact boolean True; unknown/invalid must remain engaged).
2. Mask writer units per `docs/operator-quarantine-release.md`.
3. Restore verified pre-upgrade SQLite snapshot + executor ledgers from backup manifest.
4. Redeploy previous signed candidate only if database compatibility was proven.
5. Do not auto-replay historical dispatches after restore.

## Recovery operation rollback

- Production rollback adapters remain empty (`PRODUCTION_ROLLBACK_ADAPTERS={}`).
- Do not invent platform rollback. Use observe-only escalation + operator procedure.
- Forward/DNS quarantine release never authorizes replay of prior writes.

## Database restore anti-replay

- Preserve fencing tokens, reservation history, Jira outbox, Emergency Stop, and sequence high-water marks.
- After restore, treat unknown Emergency Stop as engaged.
