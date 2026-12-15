# Main post-merge hardening — CI trigger honesty + BUILD-003 provenance

**Baseline:** `main` @ `b7e39a5d92d5fe273a3b01e0d7accfa922255f23`  
**Landed tip tree:** `0e224e19bad1a21a1a5e14f600111b49942f835f` (identical tree)  
**Phase 2:** Auditor **Final PASS** on `0e224e19` — BUILD-003 **done**  
**Hardening PR:** [#40](https://github.com/markMaly/infraops-ai/pull/40) @ `46c1139386c8f154f8c68675cf5337812e706940` — **24/24 CI SUCCESS** (ready for review)  
**Merge:** **NO** without operator GO  
**`production_go`:** **false** — Production / NUC deploy remains **NO-GO**

## Why this exists

After PR #28 merged, **no Actions runs fired on `push` to `main`**. Required honesty suites historically triggered on `pull_request` (and some `fix/**` pushes) only. Treating PR-green as “main is continuously verified” without a main-ref run is **silent honesty gap**.

This hardening:

1. Documents the pre-fix trigger matrix (honesty).
2. Adds `push: branches: [main]` to the required suites so merges re-run gates on the landed ref.
3. Keeps BUILD-003 tip_sha+image bind **external** (signed artifact + `attach-ci-matrix`) — **no tip_sha chore commits**.
4. Points branch protection at UI proof only (`BRANCH_PROTECTION_REVIEW.md`).

## Pre-hardening trigger matrix (as landed on #28)

| Workflow | `pull_request` | `push: main` | Other |
|----------|----------------|--------------|-------|
| Resolver tests | yes | **no** (only `feature/…`, `fix/**`, `gp*/**`) | — |
| Staging acceptance | yes (→ `main`) | **no** (only `fix/**`) | — |
| M6.9 Stability (incl. Extended 3600s) | yes | **no** | `workflow_dispatch` |
| Release security audit | yes | **no** | `workflow_dispatch` |
| Continuous security scanning | no | no | `schedule` + `workflow_dispatch` |

**Honesty:** PR Checks for `0e224e19` remain valid evidence for that **tree**. They are **not** the same as a post-merge `push: main` run on `b7e39a5`. Tree equality allows BUILD-003 `source_sha=0e224e19` for the remount artifact; main-ref CI is still required for continuous main honesty after this hardening lands.

## Post-hardening required triggers

These workflows **must** run on:

- every `pull_request`
- every `push` to `main`

| Workflow | Jobs of record |
|----------|----------------|
| Resolver tests | `tests`, `v2381-remount-image`, remount E2E / related |
| Staging acceptance | `staging`, `prod-equivalent-accept` |
| M6.9 Stability | `monitoring-rules`, `smoke`, **`extended` (3600s)** |
| Release security audit | `trivy`, `trivy-production-image`, `sec15-security-gates`, ZAP, gitleaks, semgrep, … |

`workflow_dispatch` remains for recovery; **skip ≠ pass**.  
Daily `continuous-security-scan` **does not** replace Release security audit on PR/main.

## BUILD-003 authentic artifact provenance

| Item | Rule |
|------|------|
| Authoritative bind | Signed CI artifact `build-003-release-evidence` / Project Store copy |
| In-repo bind JSON | Pointer only (`tip_sha: null`, `EXTERNAL_CI_ARTIFACT`) |
| `source_sha` for remount of #28 tip | `0e224e19…` (tree == main merge) |
| Complete Final PASS | **Auditor granted** on tip `0e224e19` after complete external gates |
| Forbidden | Committing tip_sha/image Id into git solely to “catch up” HEAD |

External capture path (operator/agent store, not git):  
`docs/jarvis-3.0/evidence/0e224e19/build-003-release-evidence.json` (Project Store).

## PR #40 CI status (hardening branch)

| Item | Value |
|------|-------|
| Tip | `46c1139386c8f154f8c68675cf5337812e706940` |
| Checks | **24/24 SUCCESS** |
| Mergeable | yes — **hold** until operator GO |
| After operator merge | Confirm Actions fire on `push` to `main` (honesty proof of this PR) |

Assembler / verify: `scripts/build003_release_evidence.py`  
Design: `docs/v2381/BUILD-003-EXTERNAL-EVIDENCE.md`

### Gate attach procedure (no tip_sha chore)

```bash
# When Extended + Release security + unique required CI are terminal on the tip:
python3 -B scripts/build003_release_evidence.py attach-ci-matrix \
  --evidence path/to/build-003-release-evidence.json \
  --ci-matrix path/to/ci-matrix.json \
  --out path/to/build-003-release-evidence.json

python3 -B scripts/build003_release_evidence.py verify \
  --evidence path/to/build-003-release-evidence.json \
  --expect-source-sha 0e224e19bad1a21a1a5e14f600111b49942f835f \
  --require-complete-gates
```

`ci-matrix.json` boolean keys: `prod_equivalent_accept`, `extended`, `security_suite`, `unique_required_ci`.

## Branch protection

See `BRANCH_PROTECTION_REVIEW.md`. Automation cannot assert protection (API 403). **No silent bypass.**

## Explicit non-goals

- No production deploy / NUC / physical writes  
- No auto-merge / no worker merge of this hardening PR (operator GO only)  
- No Exact image overwrite (`f98a2ed9…` frozen)  
- No inventing green for skipped jobs  
- No flipping `production_go` to true from this PR  
