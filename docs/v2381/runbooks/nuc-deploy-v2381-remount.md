# NUC deploy runbook — V2.38.1 remount (docs only)

**Timezone:** Europe/Bratislava  
**Scope:** Ubuntu 24.04 NUC layout. **No agent NUC apply.** No auto-deploy. No Exact overwrite. No E-Stop clear. Physical writes remain off. Shadow mode.

## Live layout (preserve)

| Asset | Path / unit |
|-------|-------------|
| Agent tree | `/opt/infraops-ai` |
| Auto/ops tree | `/opt/infraops-auto` |
| Agent container | `infraops-ai-agent-1` (fallback `infraops-ai-agent`) |
| Executor unit | `infraops-executor-v24.service` |
| History DB | `/opt/infraops-ai/data/history.db` |
| HTTP | `127.0.0.1:8090` |
| Edge | Existing Cloudflare tunnel |
| Observability | Existing Grafana / Prometheus / Loki (do not replace) |

## Preconditions (operator)

1. Both E-Stops engaged (resolver_settings + filesystem marker). **Do not clear.**
2. `INFRAOPS_ALLOW_PHYSICAL_WRITES=0`, `INFRAOPS_OPERATING_MODE=shadow`.
3. Record live Exact Id: must still be `sha256:f98a2ed9…` until promote.
4. Download tip CI artifact `v2381-tested-docker-archive` and verify bind:
   - `v2381-tested-image-bind.json` → `image_id`, `source_commit` (PR head tip), `agent_sha256`, `executor_sha256`
   - `sha256sum -c infraops-ai-2.38.1-remount.docker.tar.gz.sha256`
   - Accepted tip `e1700c6` evidence Id: `sha256:bbb1a55086c5db1db58c00ea979a32b370e6b0a90d6c334a11a1c917a089452e` (archive SHA-256 `6eedbcb00710c73a…`); always re-verify against tip bind before cutover.
5. Backup `history.db` (online SQLite), executor ledger, CF/Grafana/Prometheus/Loki configs, compose/unit files. Validate backup integrity and that E-Stop remains `true` / `1` in the snapshot.

## Deploy exact tested immutable image (no rebuild on NUC)

1. Transfer the **CI-tested** gzipped Docker archive (not retag/rebuild on NUC).
2. Load: `gunzip -c infraops-ai-2.38.1-remount.docker.tar.gz | docker load`
3. Confirm `docker image inspect` Id equals bind `image_id` and ≠ Exact.
4. Stop agent container only after backups: `docker stop infraops-ai-agent-1` (site-specific).
5. Keep executor E-Stop-blocked; prefer E-Stop deny over clearing.
6. Point compose/unit at the immutable Id/tag **without** rewriting Exact freeze tags.
7. Preserve mounts: `/opt/infraops-ai/data`, secrets, sock dir, CF JWKS/enrollment maps.
8. Start executor then agent; confirm UID **10001**, read-only rootfs, cap-drop ALL, no-new-privileges.
9. Auth health (localhost): `/health`, `/ready`, `/auth/session`, `/metrics/workers`, `/health/inventory` with CF JWT; anonymous must fail-closed.
10. Confirm sock ACL + SO_PEERCRED still deny unauthorized peers; shadow mutation still denied.
11. Re-check DB perms after restart (agent-owned `history.db` 0600, data dir 0750) and E-Stop still engaged.
12. Standalone MikroTik backup remains the CLI path (`scripts/run_mikrotik_daily_backup.sh`) — never `import app` on frozen Exact.

## Rollback (deterministic)

1. Stop remount agent/container.
2. Reload Exact archive / previous saved Exact Id `sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca` (or V2.37 digest recorded at cutover).
3. Restore pre-cutover `history.db` only if remount corrupted it — prefer verified backup + integrity_check; never clear E-Stop during rollback.
4. Restart executor then agent; confirm Exact Id, E-Stop, CF tunnel, Grafana/Prometheus/Loki untouched.

## Related

- [`../production-go-nogo.md`](../production-go-nogo.md)
- [`../../v2381-migration-rollback.md`](../../v2381-migration-rollback.md)
