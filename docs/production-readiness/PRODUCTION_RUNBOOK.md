# InfraOps AI — Production Runbook (consolidated)

**Release version:** 2.37  
**PR:** #3 (`fix/bug-201-202-forward-quarantine`)  
**Freeze:** no merge · no NUC deploy · no physical writes · `PRODUCTION_*` empty until explicit authorization

This is the single operator runbook for authorized production deployment. Phase status docs are historical; use this file for execution.

## Verified vs pending

| Fact | Status |
|------|--------|
| Software RC on CI-green commits (Resolver, Staging, Security, M6.9) | Verified in CI |
| Reproducible checksum generation (`scripts/release_artifacts.py`) | Software-complete |
| Deploy pending-marker / recoverable agent install (`scripts/deploy.py`) | Software-complete |
| Shadow / with_rollback / without_rollback mode aliases | Software-complete |
| Technitium dual-disrupt prevention + DNS reservation | Software-complete |
| Starlink primary / Teltonika backup policy in config template | Documented; preserve live MikroTik policy |
| GitHub branch protection | **Pending external UI verification** |
| Live NUC install with filled credentials | **Pending operator authorization** |
| Physical adapter acceptance | **Pending** |
| Live Jira SaaS authority | **Pending** |

## Release version & tag

```bash
CANDIDATE=<40-char-sha>   # must match CI-green tip used for install
python3 -B scripts/release_artifacts.py --commit "$CANDIDATE" --write --update-manifest
python3 -B scripts/release_artifacts.py --verify
git tag -s "rc-2.37-${CANDIDATE:0:12}" "$CANDIDATE" -m "InfraOps AI RC 2.37 $CANDIDATE"
```

Signature verification at install uses `/etc/infraops-allowed-signers` via `deploy.py --signers`.

## Exact commands

### Production preflight (one command)

```bash
python3 -B /opt/infraops-auto/scripts/production_preflight.py \
  --repo /opt/infraops-auto \
  --candidate "$CANDIDATE" \
  --deploy-config /root/infraops-deploy.json \
  --production-config /root/infraops-production.config.json \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers \
  --discover
```

Decision `GO` or `GO_SOFTWARE_ONLY` with empty `errors` required. Freeze keeps deploy blocked until `INFRAOPS_ALLOW_PRODUCTION_DEPLOY=1` after explicit freeze lift.

### Installation

```bash
# 1) Authorize exact SHA (operator)
python3 -B /opt/infraops-auto/scripts/release_authorization.py write \
  --path /root/infraops-release-authorization.json \
  --commit "$CANDIDATE" \
  --operator "operator@$(hostname)" \
  --scope software_install_only \
  --force

# 2) Install (interactive DEPLOY <sha>)
INFRAOPS_ALLOW_PRODUCTION_DEPLOY=1 \
  bash /opt/infraops-auto/deploy/install.sh "$CANDIDATE"
```

`scripts/deploy.py` writes a pending marker before mutating live sources; interrupted installs require manual reconciliation and never silently replay.

### Rollback (application version)

```bash
bash /opt/infraops-auto/deploy/rollback.sh "$BACKUP_ID"
# list: ls -1 /var/lib/infraops-deploy/backups
```

### Health verification

```bash
python3 -B /opt/infraops-auto/scripts/production_readiness.py \
  --health-url http://127.0.0.1:8090/health \
  --ready-url http://127.0.0.1:8090/ready \
  --expected-version 2.37 \
  --expected-commit "$CANDIDATE" \
  --state-path /var/lib/infraops-deploy/state.json \
  --database "$(jq -r '.database_paths[0]' /root/infraops-deploy.json)" \
  --agent-path "$(jq -r '.agent_path' /root/infraops-deploy.json)" \
  --executor-path "$(jq -r '.executor_path' /root/infraops-deploy.json)" \
  --discover-processes \
  --scope production
```

### Shadow activation

```bash
# EnvironmentFile / production config
INFRAOPS_OPERATING_MODE=shadow
# or production.config.json: "operating_mode": "shadow"

python3 -B /opt/infraops-auto/scripts/shadow_acceptance.py \
  --production-config /root/infraops-production.config.json
# On NUC after credentials filled:
python3 -B /opt/infraops-auto/scripts/shadow_acceptance.py \
  --production-config /root/infraops-production.config.json \
  --allow-network
```

Shadow enforces `mutations=false`. No remediation activation.

### Automatic resolving activation (per adapter only)

```bash
# Default post-acceptance target
INFRAOPS_OPERATING_MODE=with_rollback

# Explicit policy only (no automatic rollback)
INFRAOPS_OPERATING_MODE=without_rollback
```

Enable remediation **only** for adapters that passed production acceptance. Matrix: `deploy/adapter_activation_matrix.json`. Never fill `PRODUCTION_*` globally. Never remediate both Technitium peers. Preserve Starlink primary / Teltonika backup routing.

### GitHub branch protection (operator)

1. Open `https://github.com/markMaly/infraops-ai/settings/branches`.
2. Confirm required checks include Resolver tests, Staging acceptance, Release security audit, M6.9 Stability.
3. Confirm no admin bypass for the release branch policy you rely on.
4. Record evidence outside the app — application flags are **not** proof.

### Host soak

Follow `docs/production-readiness/STABILITY_72H_PROCEDURE.md` on the NUC after software install. CI M6.9 ≠ 72h host soak.

### Operator authorization procedure

1. Choose CI-green `CANDIDATE` SHA.  
2. Generate/verify checksums.  
3. Write release authorization (software_install_only; physical_writes=false).  
4. Preflight → install → health.  
5. Shadow acceptance with real config.  
6. Per-adapter activation only after acceptance evidence.  
7. Keep emergency stop fail-closed when uncertain.

## Configuration

- Deploy paths: `deploy/infraops-deploy.json.example` → `/root/infraops-deploy.json`  
- Agent env: `deploy/agent.env.example` → `/etc/infraops/agent.env`  
- Integrations: `deploy/production.config.example.json` → `/root/infraops-production.config.json`  
- Known addresses already recorded: Technitium `192.168.7.36` / `192.168.7.23`, NUC `192.168.7.25`  
- All other hosts/credentials: `MISSING_*` — fill privately; do not invent or commit secrets.

## Persistent incident storage

SQLite paths in `infraops-deploy.json` `database_paths` are backed up during install; executor ledgers are checksummed. Interrupted deploy leaves pending marker + backup for recovery.
