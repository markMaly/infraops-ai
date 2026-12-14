# V2.38.1 Final Production Acceptance — GO / NO-GO

**Repo-canonical report** (independent review reads this path — not Project Store).  
**PR:** [#27](https://github.com/markMaly/infraops-ai/pull/27) · branch `cursor/v2381-parity-security-ef08`  
**Timezone:** Europe/Bratislava

> Tip SHA / remount image Id / archive SHA-256 are bound by the CI artifact  
> `v2381-tested-image-bind.json` on the green tip. After each tip, re-read that bind  
> (and this file’s “Identity bind” section when updated).

## Dual verdict

| Gate | Verdict |
|------|---------|
| **Merge GO** | **CONDITIONAL on independent review** — mandatory CI DoD must be green on the reviewed tip |
| **Production deploy GO** | **NO-GO** — Exact frozen; no NUC apply; `production_go=false`; operator sign-off required |

### Hard constraints (must hold)

| Constraint | Status |
|------------|--------|
| Auto-deploy | Disabled |
| Physical writes | Off |
| E-Stop clear | Not performed |
| Exact `f98a2ed9` overwrite | Not performed |
| NUC apply | Not executed |
| V2.39 / #23 | Out of scope |

## Identity bind (update from tip CI)

| Item | Source |
|------|--------|
| Tip SHA | `GITHUB_SHA` / bind `source_commit` |
| Remount image Id | bind `image_id` (≠ Exact) |
| Docker archive | `infraops-ai-2.38.1-remount.docker.tar.gz` + `.sha256` (artifact `v2381-tested-docker-archive`) |
| Agent / executor SHA-256 | `remount-manifest.json` → `runtime_bundle` |
| SBOM / vulns | `trivy-v2381-remount-image.json` |
| Signed evidence | `*.sha256` sidecars next to JSON/tar |
| Exact frozen | `sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca` |

Load archive without rebuild:

```bash
sha256sum -c infraops-ai-2.38.1-remount.docker.tar.gz.sha256
gunzip -c infraops-ai-2.38.1-remount.docker.tar.gz | docker load
# Confirm loaded Id matches bind image_id before any promote.
```

## FIX-131…134 acceptance

| FIX | Requirement | Evidence |
|-----|-------------|----------|
| FIX-131 | MikroTik Port/PoE, Continuous Inspection, Remote Site Agent positive execution; overlay `None` ≠ success | `worker_positive_execution.named_overlay_non_none` + `worker_collect_execution.ok` in prod-container E2E |
| FIX-132 | Exact tested Docker archive (no substitute rebuild) | `tested_image_archive` + `v2381-tested-image-bind.json` + artifact `v2381-tested-docker-archive` |
| FIX-133 | GO/NO-GO + NUC runbook in GitHub | this file + `docs/v2381/runbooks/nuc-deploy-v2381-remount.md` |
| FIX-134 | Isolated DB backup+restore; integrity + E-Stop preserved | `checks.db_backup_restore` (`integrity_ok`, `estop_preserved`, `restore_ok`, `live_estop_unchanged`) |

## Mandatory CI (same tip)

Four workflows must be **success** on the reviewed tip SHA:

1. Release security audit  
2. Resolver tests (all jobs including `v2381-remount-image` / mandatory prod-container E2E)  
3. Staging acceptance  
4. M6.9 Stability (`extended` may skip by design)

## NUC deploy / rollback

See [`runbooks/nuc-deploy-v2381-remount.md`](runbooks/nuc-deploy-v2381-remount.md) and [`../v2381-migration-rollback.md`](../v2381-migration-rollback.md).  
**Docs only — no agent NUC apply.**

## Risks

1. Remount Id is CI-ephemeral until the tested archive is preserved; promote only the bind Id.  
2. Flattened artifacts remain — complete module isolation is **false**.  
3. Exact stays the rollback target until remount is operator-validated on NUC.

## Operator actions

1. Independent review of this report + tip CI artifacts (especially `v2381-tested-docker-archive`).  
2. Merge decision **separate** from production deploy.  
3. Production deploy only after explicit operator GO using the immutable tested Id from the bind.
