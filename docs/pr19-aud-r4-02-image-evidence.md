# AUD-R4-02 — Exact image evidence integrity (PR #19)

Fail-closed integrity for the DEP-02 production image bind. Full evidence:
store `docs/pr19-aud-r4-02-image-evidence.md` (Project Fixer).

## Rules

1. Bind must record deployable **config Id**, agent/executor SHA-256, Dockerfile
   digest, lock digest, SBOM digest, release-content SHA, scanner version, vuln DB
   freshness, scan timestamps, and installer promotion coverage.
2. Docker **config Id** ≠ OCI **registry manifest digest**. Local iidfile builds
   record `registry_manifest_digest: null` until push/pull.
3. A historical scanner report authorizes **only** its scanned config Id.
   Matching payload SHAs alone never authorize a rebuilt image.
4. Installer path (`prepare_agent` → `start_prepared_agent`) promotes the tested
   config Id. If rebuild is not reproducible, **scan the new candidate** before
   promotion.

## Helper

```bash
python3 -B scripts/aud_r4_02_image_evidence_integrity.py \
  --bind docs/aud-r2-02-production-image-digest.json
```

Authoritative config Id (DEP-02): `sha256:0c319f788d8570f3847c06b8d9df7160b50b78137f902d9ec4f3c847bdf69e7d`.
Merge / NUC / prod remain **NO-GO** until other final gates clear.
