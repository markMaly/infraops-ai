# Phase XVIII status — Final RC Audit and Direct NUC Deployment Prep

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Audited HEAD:** `4c19850566b90b83a3682fa70e9b070530d1d1de`  
**Docs tip:** `3d3294b927fbc6576e79831237ec2ed5b4b58f84`  
**Feature freeze:** no new features · no merge · no deploy · no physical  
**Updated:** 2026-12-09 Europe/Bratislava

## CI on audited tip

| Check | Conclusion |
|-------|------------|
| tests | success |
| staging | success |
| v237-artifact-acceptance | success |
| sandbox-integration | success |
| source-security / dependency-audit | success |
| M6.9 smoke / monitoring-rules | success |
| M6.9 extended | skipped (workflow_dispatch-only; correct) |

**Result:** 13/13 terminal without failures on audited `4c19850`.  
**Docs tip CI:** 13/13 success on `7b64b37`.

## Final RC audit (software)

| Area | Result |
|------|--------|
| Verification (`close_incident` / independent observe) | PASS — structured dict evidence; scalar `"healthy"` rejected |
| Authority / fencing / enrollment | PASS — registries empty; enrollment does not mutate `PRODUCTION_*` |
| Rollback / multi-step | PASS — production registries empty; lab gated `INFRAOPS_STAGING=1` |
| Jira isolation | PASS — HTTP outbox; generation-bound; no fabricated tickets |
| Adapter matrix honesty | PASS — no false production-write claims |
| Coverage gates | PASS — global 70; enrollment+worker 95; readiness+contracts 70 (unchanged) |
| M6.9 vs 72h | PASS — smoke ≠ 72h; procedure docs forbid conflation |
| Mandatory CI skips | PASS — artifact job requires fixtures; extended opt-in only |

**Confirmed defects requiring code fix:** **none**.

### Residual (documented, not active write openers)

- `production_device_adapters._authority_evidence` may mark `management.independent` from a caller config flag while dependency stays fail-closed (`ok: False` until real probe). Writes remain blocked; do not treat as production-write readiness.

## Decisions

| Gate | Decision |
|------|----------|
| Software RC audit at `4c19850` | **CONDITIONAL GO** (CI green; registries empty; no physical) |
| Automatic recovery Mode 1 | **NO-GO** |
| Merge to `main` | **NO** |
| NUC deploy / physical writes | **NO** (commands prepared only) |
| 72h soak | **NOT RUN** (procedure only) |

## NUC inventory + deploy commands (DO NOT RUN in this phase)

Host context from runbook: Intel NUC `192.168.7.25` · checkout `/opt/infraops-auto` · config `/root/infraops-deploy.json` · signers `/etc/infraops-allowed-signers`.

### A) Read-only inventory

```bash
python3 -B /opt/infraops-auto/scripts/nuc_discovery.py | tee /root/infraops-nuc-inventory.json
systemctl cat infraops-auto-deploy.service | sed -n 's/.*--signers //p'
ls -la /etc/infraops-allowed-signers /root/infraops-allowed-signers 2>/dev/null || true
test ! -e /var/lib/infraops-deploy/state.json.pending && echo 'no pending marker'
cd /opt/infraops-auto && git rev-parse HEAD && git status --porcelain
```

### B) Select candidate + write software-only authorization (operator)

```bash
cd /opt/infraops-auto
git fetch --no-tags origin
CANDIDATE=$(git rev-parse --verify origin/fix/bug-201-202-forward-quarantine^{commit})
# Prefer exact audited SHA when authorized:
# CANDIDATE=4c19850566b90b83a3682fa70e9b070530d1d1de
echo "$CANDIDATE"

python3 -B /opt/infraops-auto/scripts/release_authorization.py write \
  --path /root/infraops-release-authorization.json \
  --commit "$CANDIDATE" \
  --operator "operator@$(hostname)" \
  --scope software_install_only \
  --force
```

`physical_writes` must remain false. Green CI alone is not authorization.

### C) Read-only preflight

```bash
python3 -B /opt/infraops-auto/scripts/m610_deployment_readiness.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --candidate "$CANDIDATE" \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers

# Optional wrapper:
python3 -B /opt/infraops-auto/scripts/deploy.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --ref "$CANDIDATE" \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers \
  --preflight-only
```

Abort unless `decision=GO`.

### D) Manual signed apply (interactive — not authorized here)

```bash
python3 -B /opt/infraops-auto/scripts/deploy.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --ref "$CANDIDATE" \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers \
  --apply
# Type exactly: DEPLOY <full-sha>
```

### E) Post-deploy readiness (after an authorized apply)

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
  --scope production
```

### F) Application rollback outline (≠ recovery adapters)

1. Keep Emergency Stop engaged if execution state is unknown.  
2. Inspect `/var/lib/infraops-deploy/state.json.pending` and recorded backup dir.  
3. Do **not** restore older SQLite over newer ledgers blindly.  
4. Restore previous `app.py` / `executor.py` from checksummed backup only when DB compatibility is proven.  
5. Re-run `production_readiness.py`; confirm no unresolved execution claims.  
6. Production recovery rollback registries remain empty — observe-only escalation.

### G) 72h soak (procedure only — not evidence)

See `STABILITY_72H_PROCEDURE.md`. M6.9 CI smoke/extended are **not** 72h evidence.

## Sources

- `scripts/nuc_discovery.py`, `deploy.py`, `m610_deployment_readiness.py`, `production_readiness.py`, `release_authorization.py`
- `docs/production-readiness/DEPLOYMENT_RUNBOOK.md`, `DEPLOYMENT_TOOLING_BOOTSTRAP.md`, `ROLLBACK_RUNBOOK.md`
- Store audit: `/cursor/stores/self/internal/phase18-rc-audit.md`
