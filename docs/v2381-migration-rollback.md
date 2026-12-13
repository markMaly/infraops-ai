# V2.38.1 — Migration / rollback (software only)

**Physical writes:** off. **Emergency Stop:** do not clear from this procedure.  
**Exact `f98a2ed9`:** frozen — do **not** overwrite. Prefer **new** package remount image `infraops-ai:2.38.1-remount`.  
**NUC apply:** only after explicit operator GO (this document is dry-run / validation until then).

## Forward (2.38 → 2.38.1) — package remount preferred

1. Ensure release authorization is `software_install_only`, `physical_writes=false`, auto-deploy disabled.
2. Confirm E-Stop active on NUC; do not clear.
3. Materialize remount context (dev/CI):

```bash
python3 -B scripts/v2381_package_remount.py --out /tmp/v2381-remount-ctx
python3 -B scripts/v2381_remount_image_evidence.py --evidence-dir docs/v2381/evidence
```

4. Build/promote **new** tag only after operator sign-off (never retag/overwrite `f98a2ed9`):

```bash
docker build -t infraops-ai:2.38.1-remount /tmp/v2381-remount-ctx
docker run --rm --user 10001:10001 infraops-ai:2.38.1-remount \
  -m resolver.bootstrap.agent_main --check-import-safe
```

5. Host executor (privileged plane, separate from public agent):

```bash
INFRAOPS_ALLOW_PHYSICAL_WRITES=0 INFRAOPS_OPERATING_MODE=shadow \
  python3 -m resolver.bootstrap.executor_main
```

6. Flatten fallback (if still required): deploy may apply `upgrades/upgrade-infraops-v2381.py` via `deploy/manifest.json` — collision gates must stay green.
7. MikroTik backup: standalone CLI (`scripts/run_mikrotik_daily_backup.sh`); never `import app` on frozen Exact.

## NUC profile validation commands (dry-run — no apply)

```bash
# Identity of live Exact (must remain until GO)
# docker image inspect <live> --format '{{.Id}}'  # expect sha256:f98a2ed9…

# After operator GO only — examples, not executed by agents:
# docker pull/load infraops-ai:2.38.1-remount
# systemctl restart infraops-agent   # site-specific unit
# curl -sS http://127.0.0.1:8090/health
# curl -sS http://127.0.0.1:8090/ready
# curl -sS http://127.0.0.1:8090/v1/cloudflare/enrollment
```

## Rollback

1. Engage / confirm Emergency Stop (do not clear).
2. Restore previous runtime configs via deploy rollback helpers (`restore_runtime_configs`).
3. Revert to previous managed image / Exact `f98a2ed9` preserve tag if enrolled.
4. App rollback ≠ device rollback — no physical undo from this lane.

## Negative checks after install

- Import of bootstrap modules must not bind HTTP / propose.sock.
- `/health` alone is not GO.
- Mutation paths reject unauthenticated callers; E-Stop blocks executor write RPCs.
- Peer UID mismatch on propose.sock returns `peer_unauthorized`.
