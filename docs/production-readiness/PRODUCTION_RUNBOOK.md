# InfraOps AI — Production runbook (software install)

**Release:** 2.37  
**Freeze:** no merge / NUC / physical / `PRODUCTION_*` fill until explicitly lifted.

## Capability status

| Capability | Status |
|------------|--------|
| Signed software install (`deploy/install.sh` → `scripts/deploy.py`) | Software-complete |
| Unified preflight (auth, artifacts, host/deps/config, m610) | Integrated into deploy entrypoint |
| Deploy pending-marker / recoverable agent install | Software-complete |
| Shadow acceptance | Software-complete (mutations forced off) |
| Physical device acceptance | Pending freeze lift |
| GitHub branch-protection UI proof | External / UNKNOWN in-app |

Signature verification at install uses `/etc/infraops-allowed-signers` via `deploy.py --signers`.

## Exact commands

### One-click install (unified entrypoint)

There is **no** separate operator preflight CLI step. `deploy/install.sh` calls `scripts/deploy.py --apply`, which runs unified preflight (including release checksums) and **aborts before mutate** on any FAIL.

```bash
# 1) Authorize exact SHA (operator)
python3 -B /opt/infraops-auto/scripts/release_authorization.py write \
  --path /root/infraops-release-authorization.json \
  --commit "$CANDIDATE" \
  --operator "operator@$(hostname)" \
  --scope software_install_only \
  --force

# 2) Install (signed exact-SHA auth; no TTY required)
INFRAOPS_ALLOW_PRODUCTION_DEPLOY=1 \
  bash /opt/infraops-auto/deploy/install.sh "$CANDIDATE"
```

Optional extra confirmation (TTY only):

```bash
python3 -B /opt/infraops-auto/scripts/deploy.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --ref "$CANDIDATE" \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers \
  --production-config /root/infraops-production.config.json \
  --discover \
  --apply \
  --require-interactive-confirm
```

Unattended auto path (systemd oneshot / timer): `deploy/systemd/infraops-auto-deploy.service` → `scripts/auto_deploy.py` → shared `deploy.apply_authorized_plan` (same gates/lock as manual).

Diagnostics only (no mutations):

```bash
python3 -B /opt/infraops-auto/scripts/deploy.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --ref "$CANDIDATE" \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers \
  --production-config /root/infraops-production.config.json \
  --discover \
  --preflight-only
```

Last preflight report (history/API): `$state_path` sibling `last-preflight.json` under the deploy state directory.

`scripts/deploy.py` writes a pending marker before mutating live sources. **Safe auto-recovery** (`reconcile_interrupted_deploy`) clears pending + stale apply locks when live sources still match pre-mutate hashes and candidate startup was never attempted. Active ApplyLock directories carry boot-id + pid ownership and are never auto-deleted while the owner is alive. Any candidate write/start ambiguity **fails closed** for manual reconciliation and never silently replays. Concurrent applies use crash-safe `$state_path.lock` (`ApplyLock`).

### Finalize a recovered running candidate (no restart)

Use only when a pending transaction has `candidate_start_attempted=true`, the candidate is already running and healthy, and operator review confirms ledgers/DB/claims are acceptable. This path never rebuilds, restarts, reinstalls, or clears emergency stop.

```bash
# Authorize the exact pending candidate SHA first (same software_install_only scope).
python3 -B /opt/infraops-auto/scripts/release_authorization.py write \
  --path /root/infraops-release-authorization.json \
  --commit "$PENDING_CANDIDATE" \
  --operator "operator@$(hostname)" \
  --scope software_install_only \
  --force

INFRAOPS_ALLOW_PRODUCTION_DEPLOY=1 \
  python3 -B /opt/infraops-auto/scripts/deploy.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --ref "$PENDING_CANDIDATE" \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers \
  --production-config /root/infraops-production.config.json \
  --finalize-running-candidate
```

Idempotent: if pending is already cleared and live state already accepts the candidate, the command returns `already_finalized` after re-verifying health/ready/profile gates.

### Rollback (application version)

```bash
bash /opt/infraops-auto/deploy/rollback.sh "$BACKUP_ID"
# list: ls -1 /var/lib/infraops-deploy/backups
```

### Health verification

```bash
curl -fsS http://127.0.0.1:8090/ready
python3 -B /opt/infraops-auto/scripts/production_readiness.py --scope production
```

### Shadow acceptance (mutations off)

```bash
python3 -B /opt/infraops-auto/scripts/shadow_acceptance.py \
  --config /root/infraops-production.config.json
```

## Freeze reminder

Do not set `INFRAOPS_ALLOW_PRODUCTION_DEPLOY=1` until freeze is explicitly lifted. Physical writes and `PRODUCTION_*` registry fill remain NO-GO.
