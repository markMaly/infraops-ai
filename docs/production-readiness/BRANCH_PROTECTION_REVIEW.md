# Branch protection review — main (no silent bypass)

**Scope:** GitHub `main` on `markMaly/infraops-ai`  
**When:** post Phase 2 foundations merge (`b7e39a5` / tip `0e224e19`); Phase 2 auditor Final PASS recorded; hardening PR [#40](https://github.com/markMaly/infraops-ai/pull/40) CI green @ `46c1139`  
**Production:** **NO-GO** (`production_go` false) — this document is review evidence only; it does not authorize deploy/NUC.  
**Merge of #40:** **NO** without operator GO.

## Hard rules

1. **No silent bypass.** Do not claim “branch protection OK” from app flags, green PR Checks alone, or mergeability without a **GitHub UI (or rulesets) screenshot/export** recorded outside this repo.
2. **API gaps are UNKNOWN, not PASS.** Token/integration `403`/`404` on protection/rulesets APIs means **unverified**, never implied-enabled.
3. **Admin force-push / bypass actors** must be listed explicitly when known; unknown = treat as risk.
4. **Required checks** must match the suites that actually gate release honesty (see `MAIN_POST_MERGE_HARDENING.md`). A check that only runs on `pull_request` and never on `push: main` cannot prove the landed merge commit by itself.

## Operator UI checklist (record outside app)

Record date/time (Europe/Bratislava), operator id, and screenshot or settings export:

- [ ] Branch = `main`
- [ ] Require a pull request before merging
- [ ] Require approvals (count: ___)
- [ ] Dismiss stale reviews when new commits are pushed
- [ ] Require status checks to pass before merging
- [ ] Required check names listed (paste): ________________
- [ ] Require branches to be up to date before merging
- [ ] Require conversation resolution before merging
- [ ] Do **not** allow force pushes
- [ ] Do **not** allow deletions
- [ ] Restrict who can push / bypass (actors: ________________)
- [ ] Rulesets (if used) vs classic protection — which is authoritative: ________________
- [ ] Linear/stack merge policy noted (stacked PRs must not bypass required checks)

## This worker’s API attempt (honesty)

| Probe | Result |
|-------|--------|
| `GET /repos/.../branches/main/protection` | **403** Resource not accessible by integration |
| `GET /repos/.../rulesets` | empty / unavailable to this token |
| App-side “protected” flags | **not evidence** |

**Verdict from automation:** **UNKNOWN** — operator UI proof required.  
**Not claimed:** enforced protection, required-check set, or bypass lockdown.

## Pass criteria for this review item

- [ ] UI checklist completed and stored outside the app  
- [ ] Required checks include Resolver tests, Staging acceptance, Release security audit, M6.9 Stability (including Extended) **or** an explicitly waived named gap with owner + date  
- [ ] No undocumented admin bypass for release candidates  
