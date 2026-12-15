# BUILD-003 — External immutable release evidence (R13)

**Status:** path implemented; BUILD-003 remains **NOT IMPLEMENTED** until remedia tip freeze produces a signed artifact for that HEAD. Remount bind **HOLD**.

## Problem

Committing `tip_sha` + remount image Id into git to satisfy BUILD-003 advances HEAD, so the bind is immediately stale (self-invalidating tip_sha chore cycle).

## Decision

Authoritative tip_sha + image digest + hashes + workflow run id + gate verdicts live **only** in signed CI artifacts:

| Artifact | Contents |
|----------|----------|
| `build-003-release-evidence` | `build-003-release-evidence.json` (+ `.sha256`) content-addressed attestation |
| `v2381-tested-docker-archive` | remount archive, tested bind, Trivy, E2E evidence, same attestation |

Assembler: `scripts/build003_release_evidence.py`  
Schema: `build003_release_evidence_v1`  
In-repo `docs/v2381/aud-r4-08-v2381-candidate-bind.json` is a **pointer** (`build_003=EXTERNAL_EVIDENCE`, `tip_sha=null`) — not the bind.

## Bind fields

- `source_sha` (PR head)
- `image_id` (remount ≠ Exact)
- `agent_sha256` / `executor_sha256` / `release_content_sha256`
- `workflow.run_id` / job / artifact names
- Gates: remount, container E2E, Trivy 0C/0H, SBOM, prod-equivalent, Extended 3600s, security suite, unique required CI
- `signature_sha256` (sha256 content-addressed; same pattern as AUD-R4-08)

## Forbidden

- Tip pushes whose only purpose is to record digests / tip_sha
- Treating in-repo placeholder image Ids as acceptance evidence

## Verify

```bash
gh run download <run_id> -n build-003-release-evidence
python3 -B scripts/build003_release_evidence.py verify \
  --evidence build-003-release-evidence.json \
  --expect-source-sha <frozen_head>
```

Attach Extended / full CI later **externally** (store or re-signed artifact) via `attach-ci-matrix` — still no tip_sha chore.
