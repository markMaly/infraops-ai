# InfraOps AI — Software Release Candidate (Phase XXXVIII)

**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3)  
**Freeze:** no merge · no NUC deploy · no physical writes · `PRODUCTION_*` empty until explicit authorization

## Decision framework

| Decision | Meaning |
|----------|---------|
| `SOFTWARE_RC_READY` | Mandatory CI green; no unresolved software P0; deploy package reproducible; activation prepared but not live |
| `BLOCKED_BY_SOFTWARE` | Software defect remains |
| `BLOCKED_BY_EXTERNAL_VERIFICATION` | Software RC ready; NUC/physical/GitHub protection/live SaaS still required outside this PR |

## Production adapter states

Operator labels: `READY_READ_ONLY` · `READY_REMEDIATION` · `DISABLED_MISSING_CONFIGURATION` · `BLOCKED`

Mapped from `resolver.architecture.device_catalog` (`CapabilityStatus` + config presence). Under freeze, enrolled adapters remain `READY_READ_ONLY` for mutation authority (remediation code paths exist but registries stay empty).

| Integration | State under freeze (empty config) |
|-------------|-----------------------------------|
| MikroTik CCR2004 | `DISABLED_MISSING_CONFIGURATION` / `BLOCKED` physical |
| MikroTik CRS310/CRS328 | `DISABLED_MISSING_CONFIGURATION` / `BLOCKED` physical |
| Starlink | `DISABLED_MISSING_CONFIGURATION` → `READY_READ_ONLY` when configured |
| Teltonika 5G | `DISABLED_MISSING_CONFIGURATION` → `READY_READ_ONLY` when configured |
| Technitium DNS | `DISABLED_MISSING_CONFIGURATION` → enrolled start-only remediation after freeze lift |
| Zyxel NWA210AX | `DISABLED_MISSING_CONFIGURATION` |
| QNAP | `DISABLED_MISSING_CONFIGURATION` / `BLOCKED` until acceptance |
| Grafana/Prometheus | `DISABLED_MISSING_CONFIGURATION` → `READY_READ_ONLY` |
| Cloudflare Tunnel | `DISABLED_MISSING_CONFIGURATION` → `READY_READ_ONLY` |
| NUC Ubuntu | `BLOCKED` deploy until authorization; helpers enrolled-only |
| Raspberry Pi | `DISABLED_MISSING_CONFIGURATION` |
| Fibaro HC3 | `DISABLED_MISSING_CONFIGURATION` → `READY_READ_ONLY` |
| Jira | `READY_READ_ONLY` sync surfaces; live SaaS authority NO-GO in freeze |

Missing configuration must not crash the process (discovery returns Not configured).

## Operating modes (independently controlled)

| Activation alias | Canonical | Mutations | Auto rollback |
|------------------|-----------|-----------|---------------|
| `shadow` | Monitoring Only | No | N/A |
| `with_rollback` | Autonomous | Yes (approved adapters) | Yes |
| `without_rollback` | Automatic | Yes (explicit policy) | No |

Default post-acceptance target: `with_rollback`. Do not activate live modes in this PR without authorization.

## Deployment (software install only)

Templates: `deploy/infraops-deploy.json.example`, `deploy/agent.env.example`  
Scripts: `deploy/install.sh`, `deploy/rollback.sh`  
Runbook: `docs/production-readiness/DEPLOYMENT_RUNBOOK.md`

```bash
# Preflight (read-only)
python3 -B /opt/infraops-auto/scripts/m610_deployment_readiness.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --candidate "$CANDIDATE" \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers

# Install (authorized SHA only)
bash /opt/infraops-auto/deploy/install.sh "$CANDIDATE"

# Application rollback to prior backup id
bash /opt/infraops-auto/deploy/rollback.sh "$BACKUP_ID"
```

## Remaining external verification (not software blockers)

1. GitHub branch protection / required checks — verify in GitHub UI (app flags ≠ evidence).  
2. Live NUC install/upgrade/rollback with operator authorization.  
3. Physical adapter acceptance per device.  
4. Live Jira SaaS + production webhook auth.  
5. Fill `deploy/manifest.json` `artifact_checksums` at signed release time.  
6. 72h host soak beyond CI M6.9 job where policy requires it.

## Evidence pointers

- Mandatory CI: Resolver tests, Staging acceptance, Release security audit, M6.9 Stability  
- Architecture: `scripts/architecture_boundaries.py`  
- DNS concurrency: `reserve_authoritative_dns_peer` + `reconcile_authoritative_dns_reservations`  
- Incident/Jira hermetic: `jira_lifecycle_against_isolated_service` + incident memory tests  
- Security: Release security audit workflow + secrets scanning in CI  
