# Deployment runbook — direct production NUC (no permanent staging)

**Host:** existing Intel NUC `192.168.7.25` (Ubuntu 24.04)  
**PR policy:** Keep changes on PR #3. Do **not** merge to `main` and do **not** run production deploy without separate operator authorization.  
**CI:** Use GitHub Actions temporary containers for isolated acceptance. No dedicated staging VM is required.

## Acceptance layers (do not conflate)

| Layer | Meaning |
|-------|---------|
| Software release readiness | Green CI + signed candidate + packaged modules |
| Production installation readiness | Preflight GO + verified backup + successful install/readiness |
| Read-only capability acceptance | Observe/monitor without mutation |
| Automatic recovery acceptance | Per-operation Mode 1/2 after enrollment evidence |
| Generated-runtime CI acceptance | Mandatory `v237-generated-runtime-recovery` (Phase XXI AUD-007) proves dual-process worker recovery in isolation — **not** NUC deploy authority |
| Per-adapter physical write acceptance | Explicit hardware evidence; default blocked |
| Rollback acceptance | Application-version rollback ≠ infrastructure rollback |
| Extended stability | 72h evidence; not invented from short CI jobs |

Phase XXI: hermetic CI may set `INFRAOPS_AGENT_DATABASE` / inbox / propose-sock / HTTP port / `INFRAOPS_EXECUTOR_BASE` / `INFRAOPS_SSH_BIN`. Production NUC paths stay the signed defaults. Do not treat CI green as deploy authorization.

Phase XXIII (prep only — **do not execute** without operator authorization): software tip on PR #3 must be CI-green; enrollment must bind to generated agent/executor artifact hashes; `PRODUCTION_*` stay empty; physical adapters remain NO-GO. Use the same preflight → signed apply sequence below only after human acceptance of the Phase XXIII tip SHA.

## One-command style operator flow (software install only)

Paths below match the existing signed auto-deploy layout. Adjust only if the NUC inventory differs.

### 0) Select exact candidate SHA

```bash
cd /opt/infraops-auto
git fetch --no-tags origin
CANDIDATE=$(git rev-parse --verify origin/main^{commit})
echo "$CANDIDATE"
```

Do not deploy an unsigned or unauthorized SHA.

### 1) Write release authorization (exact SHA)

```bash
python3 -B /opt/infraops-auto/scripts/release_authorization.py write \
  --path /root/infraops-release-authorization.json \
  --commit "$CANDIDATE" \
  --operator "operator@$(hostname)" \
  --scope software_install_only \
  --force
```

`physical_writes` is always false in this file. Green CI alone is not authorization.

### 2) Read-only preflight

```bash
python3 -B /opt/infraops-auto/scripts/m610_deployment_readiness.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --candidate "$CANDIDATE" \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers
```

Abort unless `decision=GO`. Preflight is read-only. Without `--signers`, `trusted_signature` stays `NOT_VERIFIED` and decision remains `NO_GO`.

Signers path must match `deploy/systemd/infraops-auto-deploy.service` (`/etc/infraops-allowed-signers`). Discovery and tooling bootstrap: `DEPLOYMENT_TOOLING_BOOTSTRAP.md`.

Optional wrapper:

```bash
python3 -B /opt/infraops-auto/scripts/deploy.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --ref "$CANDIDATE" \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers \
  --preflight-only
```

### 3) Manual signed apply (interactive; preferred for first RC)

```bash
python3 -B /opt/infraops-auto/scripts/deploy.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --ref "$CANDIDATE" \
  --authorization /root/infraops-release-authorization.json \
  --apply
```

Type exactly: `DEPLOY <full-sha>`

This path performs verified SQLite online backup, quiescence, install, health check, and fail-closed pending-marker handling.

### 4) Timer-driven apply (only after authorization file is present)

Unit: `deploy/systemd/infraops-auto-deploy.service`  
Requires `--authorization /root/infraops-release-authorization.json`.

```bash
systemctl start infraops-auto-deploy.service
journalctl -u infraops-auto-deploy.service -b --no-pager
```

### 5) Post-deploy readiness (not /health alone)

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
  --process-spec "$(python3 - <<'PY'
import json,subprocess
from pathlib import Path
cfg=json.loads(Path('/root/infraops-deploy.json').read_text())
for role in ('agent','executor'):
    unit=cfg['process_identity'][role]['unit']
    raw=subprocess.check_output(['systemctl','show',f'--property=MainPID','--',unit],text=True)
    pid=int(raw.strip().split('=',1)[1])
    cmdline=Path(f'/proc/{pid}/cmdline').read_bytes().rstrip(b'\\x00').split(b'\\x00')
    print(json.dumps({'role':role,'pid':pid,'exe':'/usr/bin/python3','cmdline_argv':[p.decode() for p in cmdline]}))
PY
)" \
  --scope production
```

Or discover running agent/executor PIDs from `/proc` (fail-closed; exact installed path match; do not combine with `--process-spec`):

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

Discover inventory first (Phase XVIII schema 2; no secrets; do not invent results):

```bash
ssh operator@192.168.7.25 'python3 -B /opt/infraops-auto/scripts/nuc_discovery.py' | tee /root/infraops-nuc-inventory.json
```

`NOT_CONFIGURED` mandatory checks never produce production `GO`. `/ready` is required for production scope. AUD-009 requires installed artifact digests + running process identity (HTTP 200 alone is insufficient).

## Application rollback

Distinct from infrastructure recovery rollback.

1. Keep Emergency Stop engaged if execution state is unknown.
2. Inspect `/var/lib/infraops-deploy/state.json.pending` and backup directory recorded there.
3. If candidate startup was attempted, do **not** blindly restore older SQLite over newer ledgers.
4. Restore previous `app.py` / `executor.py` from the checksummed backup only when DB compatibility is proven.
5. Re-run `production_readiness.py` and confirm no unresolved execution claims.

## Phase XXI process identity (beyond cmdline)

When building `--process-spec`, include UID / cgroup / artifact digest / deploy generation after discover (Phase XXI). Example fragment per role (operator fills live values; do not invent PIDs):

```bash
python3 - <<'PY'
import hashlib, json, os, subprocess
from pathlib import Path
cfg=json.loads(Path('/root/infraops-deploy.json').read_text())
state=json.loads(Path('/var/lib/infraops-deploy/state.json').read_text())
gen=os.environ.get('INFRAOPS_DEPLOYED_COMMIT') or state.get('commit')
paths={'agent':cfg['agent_path'],'executor':cfg['executor_path']}
for role,path in paths.items():
    unit=cfg['process_identity'][role]['unit']
    raw=subprocess.check_output(['systemctl','show',f'--property=MainPID','--',unit],text=True)
    pid=int(raw.strip().split('=',1)[1])
    cmdline=Path(f'/proc/{pid}/cmdline').read_bytes().rstrip(b'\x00').split(b'\x00')
    uid=int(Path(f'/proc/{pid}/status').read_text().split('Uid:')[1].split()[0])
    cgroup=Path(f'/proc/{pid}/cgroup').read_text().splitlines()[0]
    digest=hashlib.sha256(Path(path).read_bytes()).hexdigest()
    print(json.dumps({
        'role':role,'pid':pid,'exe':'/usr/bin/python3','cmdline_argv':[p.decode() for p in cmdline],
        'uid':uid,'cgroup_contains':'infraops','artifact_path':path,'artifact_sha256':digest,
        'deploy_generation':gen,
    }))
PY
```

## STOP — human acceptance required

Software Phase XXI / XXIII hermetic paths are CONDITIONAL GO on CI-green tips (see archived `docs/archive/phase-status/PHASE21_STATUS.md`, `docs/archive/phase-status/PHASE23_STATUS.md`). **Do not proceed** without separate human authorization for:

1. Merge of PR #3 to `main`
2. NUC deploy / signed apply of any candidate SHA
3. Clearing Emergency Stop for automatic recovery
4. Filling `PRODUCTION_ROLLBACK_ADAPTERS` / `PRODUCTION_MULTI_STEP_PLANS`
5. Any physical adapter write (MikroTik / QNAP / Malachov / unaccepted hardware)

Until then: keep registries empty; keep physical blocked; treat CI green as software evidence only.

## Hard rules

- Do not merge PR #3 to `main` without explicit operator approval (main may auto-deploy).
- Do not enable production write adapters, rollback registry entries, or Malachov writes without acceptance.
- Do not require a permanent staging server; keep CI isolation tests.
- Do not treat Mode observe-only as a permanent second install — use it as a safety fallback on the same NUC.
- Do not treat M6.9 smoke as 72h soak (`STABILITY_72H_PROCEDURE.md`).
