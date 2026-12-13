# V2.38.1 remount image evidence

CI job `v2381-remount-image` writes:

- `v2381-remount-image-evidence.json` (+ `.sha256`) — build + optional `--check-import-safe` smoke only (`satisfies_prod_container_e2e=false`)
- `v2381-prod-container-e2e-evidence.json` (+ `.sha256`) — **mandatory** real `agent_main` HTTP E2E under production security profile
- `remount-manifest.json`
- optional `trivy-v2381-remount-image.json`

Import-safe smoke **does not** satisfy operator P0 acceptance. Production-container evidence must show `real_agent_main=true`, `real_http_server=true`, and `import_safe_only=false`, plus hardened profile flags (`read_only_rootfs`, `cap_drop_all`, `no_new_privileges`, agent UID 10001) and production CF JWT negative/positive checks.

These artifacts prove a **new** `infraops-ai:2.38.1-remount` image distinct from frozen Exact `sha256:f98a2ed9…`. They do **not** authorize NUC apply or production GO.
