# V2.38.1 remount image evidence

CI job `v2381-remount-image` writes under this directory (gitignored except this README):

- `v2381-remount-image-evidence.json` (+ `.sha256`) — build + optional `--check-import-safe` smoke only (`satisfies_prod_container_e2e=false`)
- `v2381-prod-container-e2e-evidence.json` (+ `.sha256`) — **mandatory** real `agent_main` HTTP E2E under production security profile
- `v2381-tested-image-bind.json` (+ `.sha256`) — FIX-132 bind: tip commit, image Id, agent/executor hashes, archive SHA-256, Trivy pointer
- `infraops-ai-2.38.1-remount.docker.tar.gz` (+ `.sha256`) — exact tested image archive (`docker save` of the E2E Id, gzipped; **not** rebuilt)
- `remount-manifest.json`
- optional `trivy-v2381-remount-image.json`

Downloadable pack: GitHub Actions artifact **`v2381-tested-docker-archive`** (90-day retention) plus the full **`v2381-remount-image-evidence`** upload.

Import-safe smoke **does not** satisfy operator P0 acceptance. Production-container evidence must show `real_agent_main=true`, `real_http_server=true`, and `import_safe_only=false`, plus hardened profile flags (`read_only_rootfs`, `cap_drop_all`, `no_new_privileges`, agent UID 10001) and production CF JWT negative/positive checks.

FIX-131 requires `worker_positive_execution.named_overlay_non_none` and `worker_collect_execution.ok` (MikroTik Port/PoE, Continuous Inspection, Remote Site Agent).  
FIX-134 requires `checks.db_backup_restore.ok` with integrity + E-Stop preserved on isolated restore.

These artifacts prove a **new** `infraops-ai:2.38.1-remount` image distinct from frozen Exact `sha256:f98a2ed9…`. They do **not** authorize NUC apply or production GO.
