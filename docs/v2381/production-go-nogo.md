# V2.38.1 Final Production Acceptance — GO / NO-GO

**Repo-canonical report** (independent review reads this path — not Project Store).  
**PR:** [#27](https://github.com/markMaly/infraops-ai/pull/27) · branch `cursor/v2381-parity-security-ef08`  
**Timezone:** Europe/Bratislava  
**Evidence tip (FIX-131…134):** `a0e817440886d73642e775da2d2de28bc33d368c`  
**Follow-up:** Semgrep `shell=True` removed; await tip CI including security audit.

## Dual verdict

| Gate | Verdict |
|------|---------|
| **Merge GO** | **CONDITIONAL on independent review** — Resolver/Staging/M6.9 green on `a0e8174`; security audit blocked only by Semgrep `shell=True` (fixed in follow-up commit) |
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

## Identity bind (`a0e8174` remount E2E)

| Item | Value |
|------|-------|
| Tip SHA | `a0e817440886d73642e775da2d2de28bc33d368c` |
| Remount image Id | `sha256:b3d79e7668794b7a31e6449360ba12f52ef2284e3ea1ba6ceb87e7673f82606b` ≠ Exact |
| Docker archive | `infraops-ai-2.38.1-remount.docker.tar.gz` |
| Archive SHA-256 | `011800135a0113d5637e9dc70ba8eba7980be32ef4a1a47fc44a286ec34edd26` (~39 MiB) |
| Agent SHA-256 | `585d574ae57c2b8d8e64f788aaae2e064c6331b28de5d433281f4e3246e5c0bf` |
| Executor SHA-256 | `42a12d1e59aeae7da5b2ca1738d7920565cdba2f081eb56a9cb6bbbd58ae5bbe` |
| SBOM / vulns | `trivy-v2381-remount-image.json` in CI artifact |
| Exact frozen | `sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca` |

CI artifact: **`v2381-tested-docker-archive`** on Resolver tests run [49373147277](https://github.com/markMaly/infraops-ai/actions/runs/49373147277).

```bash
sha256sum -c infraops-ai-2.38.1-remount.docker.tar.gz.sha256
gunzip -c infraops-ai-2.38.1-remount.docker.tar.gz | docker load
# Confirm loaded Id == sha256:b3d79e7668794b7a31e6449360ba12f52ef2284e3ea1ba6ceb87e7673f82606b
```

> Note: bind JSON `source_commit` on this run recorded the PR merge SHA (Actions quirk). Follow-up binds PR head tip.

## FIX-131…134 evidence (`a0e8174`)

| FIX | Status | Evidence |
|-----|--------|----------|
| FIX-131 | **PASS** | Overlay values `1` for Port/PoE/CI/RSA; `worker_collect_execution.ok` with latest rows; `automatic_write` false |
| FIX-132 | **PASS** | `tested_image_archive.ok`; archive SHA above; `rebuilt_for_archive=false` |
| FIX-133 | **PASS** | this file + `runbooks/nuc-deploy-v2381-remount.md` in GitHub |
| FIX-134 | **PASS** | `db_backup_restore`: integrity_ok, estop_preserved, restore_ok, live_estop_unchanged |

## Mandatory CI (`a0e8174`)

| Workflow | Run | Conclusion |
|----------|-----|------------|
| Release security audit | [49373147290](https://github.com/markMaly/infraops-ai/actions/runs/49373147290) | **failure** (semgrep `shell=True` only — fixed follow-up) |
| Resolver tests | [49373147277](https://github.com/markMaly/infraops-ai/actions/runs/49373147277) | **success** (incl. remount E2E + archive) |
| Staging acceptance | [49373147324](https://github.com/markMaly/infraops-ai/actions/runs/49373147324) | **success** |
| M6.9 Stability | [49373147458](https://github.com/markMaly/infraops-ai/actions/runs/49373147458) | **success** |

## NUC deploy / rollback

See [`runbooks/nuc-deploy-v2381-remount.md`](runbooks/nuc-deploy-v2381-remount.md). **Docs only — no agent NUC apply.**

Promote only the tested Id above (or successor tip bind if CI rebuilds remount). Keep Exact as rollback.

## Operator actions

1. Await green security audit on Semgrep follow-up tip.  
2. Independent review of this report + `v2381-tested-docker-archive`.  
3. Merge decision **separate** from production deploy.  
4. Production deploy only after explicit operator GO.
