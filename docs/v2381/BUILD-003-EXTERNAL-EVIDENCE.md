# BUILD-003 — External immutable release evidence (R13+)

**Status (post #40 merge @ `18cfec7`):** v1 path (content-addressed) remains for compatibility; **authentic** BUILD-003 provenance requires the Ed25519 companion (`trusted_release_provenance_v1`). Unkeyed SHA-256 ≠ cryptographic signature. Remount Exact bind **HOLD**. `production_go` **false**. In-repo bind stays a **pointer** (`tip_sha: null`). See `docs/production-readiness/MAIN_POST_MERGE_HARDENING.md` and `docs/production-readiness/TRUSTED_ARTIFACT_PROVENANCE.md`.

## Problem

1. Committing `tip_sha` + remount image Id into git to satisfy BUILD-003 advances HEAD (self-invalidating tip_sha chore cycle).
2. `signature_sha256` as a self-hash of the JSON (`sha256-content-addressed`) proves integrity against itself but **anyone can rewrite the payload and recompute the hash** — it is not a trusted signature.

## Decision

Authoritative tip_sha + image digest + hashes + workflow identity + gate verdicts live **only** in CI artifacts:

| Artifact | Contents | Trust |
|----------|----------|-------|
| `build-003-release-evidence` | `build003_release_evidence_v1` (+ `.sha256`) | Integrity helper only — **insufficient alone** |
| `trusted-release-provenance` | `trusted_release_provenance_v1` Ed25519 + workflow identity + source/tree bind | **Required for authentic BUILD-003** |
| `independent-acceptance-evidence` | Separate Ed25519 acceptance doc | Independent of build evidence |
| `v2381-tested-docker-archive` | remount archive, tested bind, Trivy, E2E, provenance | Digest-consistent bundle |

Assemblers:
- `scripts/build003_release_evidence.py` (v1 content-addressed)
- `scripts/trusted_release_provenance.py` (Ed25519 + SBOM + cross-artifact)
- `scripts/deploy_authorization.py` (fail-closed; default DENY)

In-repo `docs/v2381/aud-r4-08-v2381-candidate-bind.json` is a **pointer** (`tip_sha=null`) — not the bind.

## Authentic bind fields (trusted_release_provenance_v1)

- Ed25519 `signature_ed25519` + `public_key_ed25519` (not unkeyed SHA-256)
- GitHub workflow identity (repository allowlist, workflow name, run_id, workflow_sha)
- `source_sha` + `git_tree_sha` (Exact source SHA + git tree bind; for #28 remount use `0e224e19…` even when `main` was merge `b7e39a5` with identical tree)
- Immutable container `image_id` (`sha256:<64 hex>`, ≠ Exact frozen)
- Real CycloneDX SBOM validation (`sbom.validated`)
- Cross-artifact digest consistency (remount / tested / E2E / archive)
- Independent acceptance evidence (separate key)
- `production_go: false` always inside provenance; deploy auth fail-closed

v1 helper fields (insufficient alone): `agent_sha256` / `executor_sha256` / `workflow.run_id` / gates including Extended + security + unique CI / `signature_sha256` content-addressed.

`release_artifacts.py --verify` checks complete package, upgrade and migration
inventories against the local files, including the package digest. Its `--repo`
option selects the checkout containing both the manifest and checksums for read
and write operations. Verification does not establish that those files came from
the declared commit, authenticate a release, or replace the external
source/tree-bound provenance and acceptance above.

## Forbidden

- Tip pushes whose only purpose is to record digests / tip_sha
- Treating in-repo placeholder image Ids as acceptance evidence
- Claiming Final PASS while Extended / security / unique gates are PENDING
- Claiming BUILD-003 authentic provenance from unkeyed SHA-256 alone
- Claiming branch protection without verified repository settings / UI proof
- Auto-deploy / Exact overwrite / physical writes

## Verify

```bash
gh run download <run_id> -n trusted-release-provenance
python3 -B scripts/trusted_release_provenance.py verify \
  --provenance trusted-release-provenance.json \
  --acceptance independent-acceptance-evidence.json \
  --expect-source-sha <frozen_head> \
  --expect-git-tree-sha <tree_sha> \
  --require-ci-identity

# Must DENY without dual operator GO:
python3 -B scripts/deploy_authorization.py check \
  --provenance trusted-release-provenance.json \
  --acceptance independent-acceptance-evidence.json
```

v1 helper (insufficient alone):

```bash
python3 -B scripts/build003_release_evidence.py verify \
  --evidence build-003-release-evidence.json \
  --expect-source-sha <frozen_head>
```

Attach Extended / full CI later **externally** (store or re-signed artifact) via `attach-ci-matrix` — still no tip_sha chore. Complete v1 package:

```bash
python3 -B scripts/build003_release_evidence.py verify \
  --evidence build-003-release-evidence.json \
  --expect-source-sha <frozen_head> \
  --require-complete-gates
```
