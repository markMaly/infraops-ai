# V2.38.1 Final Production Acceptance — GO / NO-GO

**Repo-canonical report** (independent review reads this path — not Project Store).  
**PR:** [#27](https://github.com/markMaly/infraops-ai/pull/27) · branch `cursor/v2381-parity-security-ef08`  
**Timezone:** Europe/Bratislava  
**Final tip SHA:** `e1700c61f75d80167cc90581133b7bf58edc6092`  
**Product content:** `8df0ee6215994fd65af43e310f720128e5135b41` (tip = empty re-trigger after Grafana E2E flake)

## Dual verdict

| Gate | Verdict |
|------|---------|
| **Merge GO** | **CONDITIONAL on independent review** — all four mandatory workflows **success** on tip `e1700c6`; FIX-131…134 evidence bound below |
| **Production deploy GO** | **NO-GO** — Exact frozen; no NUC apply; `production_go=false`; operator sign-off required |

### Hard constraints (held)

| Constraint | Status |
|------------|--------|
| Auto-deploy | Disabled |
| Physical writes | Off |
| E-Stop clear | Not performed |
| Exact `f98a2ed9` overwrite | Not performed |
| NUC apply | Not executed |
| V2.39 / #23 | Out of scope |

## Identity bind (tip `e1700c6` remount E2E)

| Item | Value |
|------|-------|
| Tip / bind `source_commit` | `e1700c61f75d80167cc90581133b7bf58edc6092` |
| Remount image Id | `sha256:bbb1a55086c5db1db58c00ea979a32b370e6b0a90d6c334a11a1c917a089452e` ≠ Exact |
| Docker archive | `infraops-ai-2.38.1-remount.docker.tar.gz` |
| Archive SHA-256 | `6eedbcb00710c73ae2e7539104d823951b2c69a6c309d4421be97b255c80e033` (~39 MiB) |
| Agent SHA-256 | `585d574ae57c2b8d8e64f788aaae2e064c6331b28de5d433281f4e3246e5c0bf` |
| Executor SHA-256 | `42a12d1e59aeae7da5b2ca1738d7920565cdba2f081eb56a9cb6bbbd58ae5bbe` |
| SBOM / vulns | `trivy-v2381-remount-image.json` in CI artifact |
| Exact frozen | `sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca` |
| Complete module isolation | **false** |

CI artifact: **`v2381-tested-docker-archive`** on Resolver tests run [49381527050](https://github.com/markMaly/infraops-ai/actions/runs/49381527050).

```bash
sha256sum -c infraops-ai-2.38.1-remount.docker.tar.gz.sha256
# expect 6eedbcb00710c73ae2e7539104d823951b2c69a6c309d4421be97b255c80e033
gunzip -c infraops-ai-2.38.1-remount.docker.tar.gz | docker load
# Confirm loaded Id == sha256:bbb1a55086c5db1db58c00ea979a32b370e6b0a90d6c334a11a1c917a089452e
```

## FIX-131…134 evidence

| FIX | Status | Evidence |
|-----|--------|----------|
| FIX-131 | **PASS** | Overlay values non-None (`1`) for Port/PoE/CI/RSA; `worker_collect_execution.ok`; writes remain off |
| FIX-132 | **PASS** | `tested_image_archive.ok`; archive SHA above; `rebuilt_for_archive=false`; bind `source_commit` = tip |
| FIX-133 | **PASS** | this file + [`runbooks/nuc-deploy-v2381-remount.md`](runbooks/nuc-deploy-v2381-remount.md) in GitHub |
| FIX-134 | **PASS** | `db_backup_restore`: integrity_ok, estop_preserved, restore_ok, live_estop_unchanged |

## Mandatory CI (same tip `e1700c6`)

| Workflow | Run | Conclusion |
|----------|-----|------------|
| Release security audit | [49381527054](https://github.com/markMaly/infraops-ai/actions/runs/49381527054) | **success** (Semgrep included) |
| Resolver tests | [49381527050](https://github.com/markMaly/infraops-ai/actions/runs/49381527050) | **success** (all jobs; remount E2E + archive) |
| Staging acceptance | [49381527022](https://github.com/markMaly/infraops-ai/actions/runs/49381527022) | **success** |
| M6.9 Stability | [49381527036](https://github.com/markMaly/infraops-ai/actions/runs/49381527036) | **success** (`extended` skipped by design) |

## NUC deploy / rollback

See [`runbooks/nuc-deploy-v2381-remount.md`](runbooks/nuc-deploy-v2381-remount.md) and [`../v2381-migration-rollback.md`](../v2381-migration-rollback.md).  
**Docs only — no agent NUC apply.**

Promote only the tested Id above. Keep Exact as rollback. Preserve CF tunnel + Grafana/Prometheus/Loki. Keep both E-Stops, shadow mode, physical writes off.

## Risks

1. Remount Id is CI-built; promote only the bind Id / archive SHA above — never NUC rebuild.  
2. Flattened artifacts remain — incomplete module isolation.  
3. Exact stays the rollback target until remount is operator-validated on NUC.

## Operator actions

1. **Independent review** of this report + CI artifact `v2381-tested-docker-archive`.  
2. Merge decision **separate** from production deploy.  
3. Production deploy only after explicit operator GO using immutable Id `sha256:bbb1a55086c5db1db58c00ea979a32b370e6b0a90d6c334a11a1c917a089452e`.
