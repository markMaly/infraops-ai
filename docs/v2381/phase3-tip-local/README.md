# Phase 3 tip-local AUD-R4-08 bind (draft #31 only)

| Field | Value |
|-------|-------|
| **Scope** | Tip-local for Phase 3 draft PR `#31` (`cursor/phase3-digital-twin-4b3e`) |
| **Authoritative release bind** | `docs/v2381/aud-r4-08-v2381-candidate-bind.json` on **main** |
| **BUILD-003 on Phase 2 tip `0e224e19`** | Binds agent `24a1031c…` (Final PASS) — **authoritative** |
| **This tip-local agent** | `d0332106…` (deterministic `generate_release_agent_v2381()` under CPython **3.12.3** on this tip) |
| **Hermetic Python** | **3.12.3** (AUD-R5-01 — floating 3.12 drifts digests) |
| **Exact** | Untouched (`f98a2ed9` / `b838674e…`) |
| **Production** | **NO-GO** |
| **Merge** | Do **not** merge tip-local digests over main release-bind artifacts |

## Why tip-local exists

AUD-R4-08 `v2381-hotfix` verifies generated agent/executor/content SHAs against the candidate bind. On this Phase 3 tip, Dockerfile regenerate under CPython 3.12.3 yields `d0332106…`, which diverges from the signed BUILD-003 Final PASS bind `24a1031c…` for `0e224e19`.

Auditor guidance: **do not change Phase 2 release-bind artifacts on the feature PR**. Prefer a tip-local bind for AUD-R4-08 on this branch only, and document the divergence so BUILD-003 evidence on main stays authoritative.

## How CI selects it

`scripts/aud_r4_08_prod_staging_accept.py` loads:

1. `INFRAOPS_V2381_CANDIDATE_BIND_PATH` if set (tip-local override)
2. else `docs/v2381/aud-r4-08-v2381-candidate-bind.json` (authoritative)

Staging `prod-equivalent-accept` sets the env override **only when** this tip-local file exists. SHA verification gates remain hard; Exact freeze lane unchanged.

## Divergence table

| Digest | Authoritative (main / BUILD-003 Final PASS @ `0e224e19`) | Tip-local (#31, 3.12.3) |
|--------|------------------------------------------------------|-----------------|
| `app_py_sha256` / agent | `24a1031c…` | `d0332106…` |
| `executor_sha256` | `9664cf65…` | `9664cf65…` (same) |
| `release_content_sha256` | `aa8ef34e…` | `8fc5ca7d…` |
| `tip_sha` | `null` | `null` |
