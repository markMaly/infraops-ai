# Trusted artifact provenance (Workstream A)

**PR scope:** separate draft [#41](https://github.com/markMaly/infraops-ai/pull/41); rebased onto `main` after [#40](https://github.com/markMaly/infraops-ai/pull/40) merge (`18cfec72…`).  
**Production:** **NO-GO** — `production_go` false; no merge without **new** operator GO; no deploy/Exact/physical.  
**Branch protection:** **UNKNOWN / not claimed** (see below).

## Why

BUILD-003 v1 (`build003_release_evidence_v1`) uses `sha256-content-addressed` — an unkeyed self-hash. That is **not** a cryptographic signature: a rewritten payload gets a new matching hash. Authentic release provenance requires Ed25519 + workflow identity + source/tree bind.

## What this change adds

| Capability | Implementation |
|------------|----------------|
| Trusted artifact signing | `scripts/trusted_release_provenance.py` Ed25519 |
| Cryptographic trust roots | In-repo pin file `docs/v2381/provenance-trust-roots.json`; env allowlists cannot invent roots |
| Signer identity | `public_key_ed25519` + `key_source`; ephemeral blocked for production deploy |
| Provenance verification | `verify` subcommand; rejects unkeyed algorithm |
| GitHub workflow identity | Assemble binds OIDC+Actions; **verify re-proves** Actions API (signed `independent_binding` alone is insufficient) and binds the Ed25519 signer to `docs/v2381/provenance-trust-roots.json`. Empty pin lists fail closed. CI artifact integrity uses `--ci-integrity` and is not production trust. |
| Remount signature before finalize | `attach-ci-matrix` verifies the original remount Ed25519 signature before re-signing and preserves it as `remount_provenance` |
| Exact source SHA + git tree | `source_sha` + `git_tree_sha` (`git rev-parse HEAD^{tree}`) |
| Immutable container digest | `sha256:<64 hex>`; Exact collision + stale Ids rejected |
| Trusted CI/security results | Remount leaves gate PENDING; `trusted-release-finalize` re-collects after the suite and verify requires complete gates |
| Real SBOM validation | Remount-image CycloneDX only; Exact frozen in-repo SBOM is never a fallback |
| Cross-artifact digest consistency | remount / tested / E2E / archive agreement |
| Independent acceptance evidence | separate Ed25519 key + `independent_acceptance_evidence_v1` |
| Fail-closed deploy authorization | `scripts/deploy_authorization.py` default DENY; ledger single-use consume; replay rejected without relying on `--prior-authorization` |
| Adversarial coverage (AUD-FR-003) | `tests/test_aud_fr_003_adversarial_provenance.py` |
| Safe branch-scoped CI concurrency | `concurrency:` on Resolver / Staging / M6.9 / Release security |

### Adversarial tests (must fail closed)

Forged evidence (unkeyed rehash / tamper / swapped sig), substituted digests, incorrect workflow identity, unauthorized / ephemeral keys, replayed authorization artifacts, self-authorized acceptance flags.

## Branch protection honesty

Probed during this work (Europe/Bratislava):

| Probe | Result |
|-------|--------|
| `GET /repos/markMaly/infraops-ai/branches/main/protection` | **403** Resource not accessible by integration |
| `GET /repos/.../rulesets` | `[]` |
| `GET /repos/.../branches/main` → `protected` | **`false`** |

**Verdict:** branch protection is **not verified / appears unset**. This document does **not** claim protection is enforced. Operator UI proof remains required (`BRANCH_PROTECTION_REVIEW.md` on #40 when present).

## Operator / CI usage

```bash
python3 -B scripts/trusted_release_provenance.py assemble \
  --evidence-dir docs/v2381/evidence \
  --acceptance-verdict HOLD \
  --require-ci-identity

python3 -B scripts/deploy_authorization.py check \
  --provenance docs/v2381/evidence/trusted-release-provenance.json \
  --acceptance docs/v2381/evidence/independent-acceptance-evidence.json
# expect: authorized=false (fail-closed)
```

Optional long-lived signing key: `INFRAOPS_PROVENANCE_SIGNING_KEY_PEM` (Ed25519 PEM). Absent → ephemeral CI key with honest `key_source=ephemeral_ci`.

## Explicit non-goals

- No merge to `main` / no auto-deploy / no NUC / no Exact overwrite / no physical writes  
- No claim that #40 BUILD-003 “done” implies cryptographic provenance  
- No claim of branch protection without UI/settings proof  
