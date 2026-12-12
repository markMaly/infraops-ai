## Phase XXXVIII — Final Production Blocker Resolution & Release Candidate

### SHAs
- **Starting SHA:** `835a057dc89fe6188f74cbdf36454bc7bcc3e47c`
- **Final SHA:** `9403dec` (tip includes software fixes `561888d` + status docs)

### Bugs discovered / fixed
- **BUG-XXXVII-011 (P0):** DNS concurrent reservation incomplete on non-POSIX; legacy slot could race authoritative claims; missing crash reconcile for stale `service:dns*` rows → **fixed** (portable flock/thread lock, legacy exclusion, `reconcile_authoritative_dns_reservations`, thread + multiprocess tests).
- **Technitium worker stop default:** silent `lambda: False` allowed mutations when probe omitted → **fixed** fail-closed via `unified_executor_stop_active`.
- **BUG-XXXVII-012:** runtime integration matrix gaps / hermetic vs prod path ambiguity → **audited**; matrix notes hermetic-only lab transports; prod path = flattened artifact + continuous worker.
- **BUG-XXXVII-006/007/008:** accepted for RC (correct/tested; line count alone not a blocker).
- Prior tip `1d5b458` CI green for Resolver, Staging, Security, M6.9; verify mandatory CI on final tip.

### CI status
- Mandatory workflows must be **green on final tip** (Resolver tests, Staging acceptance, Release security audit, M6.9 Stability).

### Production adapter status (freeze)
Explicit labels: `READY_READ_ONLY` / `READY_REMEDIATION` / `DISABLED_MISSING_CONFIGURATION` / `BLOCKED` via `ProductionAdapterState`. Under freeze + empty config, integrations are **DISABLED_MISSING_CONFIGURATION** or **BLOCKED**; enrolled remediation remains non-activated (`PRODUCTION_*` empty). See `docs/production-readiness/RELEASE_CANDIDATE.md`.

### Software blockers remaining
- None that block a software RC if CI on the final tip is green.
- Monolith LOC in `runtime.py` / `software_rollback_contracts.py` remains technical debt, not a P0 safety defect.

### External production blockers remaining
- GitHub branch protection / required checks (**UNKNOWN** without independent UI verification).
- Live NUC install/upgrade/rollback with operator authorization.
- Physical device acceptance; live Jira SaaS; fill `artifact_checksums` at signed release.
- Optional host soak beyond CI M6.9 duration per policy.

### Exact deployment commands
```bash
python3 -B /opt/infraops-auto/scripts/m610_deployment_readiness.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --candidate "$(git rev-parse HEAD)" \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers

bash /opt/infraops-auto/deploy/install.sh "$(git rev-parse HEAD)"
```

### Exact rollback commands
```bash
bash /opt/infraops-auto/deploy/rollback.sh "$BACKUP_ID"
```

### Required operator actions
1. Wait for mandatory CI green on the final tip.
2. Independently verify GitHub branch protection.
3. Do **not** merge, deploy to NUC, or mutate production until freeze is explicitly lifted.
4. Choose activation mode only after acceptance: `shadow` → `with_rollback` (default target) → `without_rollback` only with explicit policy.

### Release decision
**BLOCKED_BY_EXTERNAL_VERIFICATION** (software RC prepared; production activation and external gates remain).
