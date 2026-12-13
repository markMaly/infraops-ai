# Production Release Candidate Checklist — V2.38 (PR #19)

**Do not deploy current `main` V2.38.** It predates JARVIS Next Generation UX/security fixes on draft [#19](https://github.com/markMaly/infraops-ai/pull/19).

**Target:** corrected V2.38 from `feature/jarvis-next-generation` only, after **all** gates pass.  
**Hard rule:** no merge / NUC / production deploy without **explicit operator approval**. Do not lower quality to meet schedule.

## Gates (all required)

| # | Gate | Status owner | Notes |
|---|------|--------------|-------|
| 1 | Tip CI green (required jobs incl. Playwright + artifact + generated-runtime) | CI | Re-verify after every tip move |
| 2 | BUG-FR-001…057 regression green | Software | Suites under `tests/test_bug_fr_*` (028+ assigned; consolidator “none assigned” was wrong) |
| 3 | Generated runtime independent validation | Software / CI | `v237-artifact-acceptance`, `v237-generated-runtime-recovery`, AST runtime |
| 4 | Browser UI/UX + GHA gallery **harness** | UI sibling | Artifact `pr19-ui-acceptance-gallery` **≠ RC-05 human visual pass**. Operator pack: [`docs/ux/RC05_OPERATOR_ACCEPTANCE.md`](../ux/RC05_OPERATOR_ACCEPTANCE.md) |
| 5 | Admin login + application workflows | Auth + Playwright | Login, password change, CSRF, nav/workflows |
| 6 | Full regression + security + architecture | CI | `tests`, `source-security`, `dependency-audit`, staging |
| 7 | Extended stability | Operator host | **72h soak NOT substitutable by unit smoke** — see `STABILITY_72H_PROCEDURE.md` |
| 8 | Checksums + migrations + backup + rollback | Release eng | `release_artifacts.py --verify`; migration `validate_all`; `deploy/rollback.sh` verifies checksums first |
| 9 | Freeze flags remain until operator lifts | Release eng | `deploy/release-checksums.json` `freeze.*` |
| 10 | Explicit operator approval to merge/deploy | Operator | Draft PR stays draft until approved |
| 11 | Cloudflare live enrollment + attestation (AUD-03) | Operator | [`CLOUDFLARE_LIVE_ENROLLMENT.md`](./CLOUDFLARE_LIVE_ENROLLMENT.md) — **public interactive access HOLD** until production security acceptance; no agent live CF |

## Operator commands (after tip green)

```bash
# Bind integrity pin to verified green tip SHA
python3 -B scripts/release_artifacts.py --commit <40-char-tip> --write --update-manifest
python3 -B scripts/release_artifacts.py --verify

# Migration chain
python3 -B -c "from upgrades.migration_framework import validate_all; print(validate_all() or 'ok')"

# Rollback wrapper refuses missing/mismatched checksums
./deploy/rollback.sh <backup_id>
```

## Explicit external blockers

- Live NUC / physical writes
- Signing tags (`git tag -s`)
- 72h stability soak host
- Merge of draft #19
- Live Cloudflare Tunnel/Access/WAF/DNS enrollment (operator-only; see AUD-03)
- Public interactive enable before Cloudflare attestation + production security acceptance
