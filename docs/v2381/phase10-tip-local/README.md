# Phase 10 tip-local AUD-R4-08 bind (draft #37 only)

| Field | Value |
|-------|-------|
| **Scope** | Tip-local for Phase 10 draft PR `#37` (`cursor/phase10-premium-ux-8552`) |
| **Authoritative release bind** | `docs/v2381/aud-r4-08-v2381-candidate-bind.json` on **main** |
| **BUILD-003 on Phase 2 tip `0e224e19`** | Still binds agent `24a1031c…` (PARTIAL / HOLD) — **authoritative** |
| **This tip-local agent** | ``49fdbaa7…` (post UI brace sync; prior tip-local was 3fc1fd0d…)` (deterministic `generate_release_agent_v2381()` on this branch tip) |
| **Exact** | Untouched (`f98a2ed9` / `b838674e…`) |
| **Production** | **NO-GO** |
| **Merge** | Do **not** merge tip-local digests over main release-bind artifacts |

## Why tip-local exists

AUD-R4-08 `v2381-hotfix` verifies generated agent/executor/content SHAs against the candidate bind. Phase 10 READY adds premium UX contracts / acceptance harness / presentation API and the `_TWIN_PATH_PREFIXES` ∪ `_PREMIUM_UX_PATH_PREFIXES` rate-bucket union into `http_security.py`, which flattens into the generated agent, so tip regenerate yields ``49fdbaa7…` (post UI brace sync; prior tip-local was 3fc1fd0d…)` vs BUILD-003 PARTIAL `24a1031c…`.

Do **not** rewrite Phase 2 release-bind artifacts on this feature PR. Prefer tip-local bind for AUD-R4-08 on this branch only. Do not overwrite other phases' tip-local barrels (`phase3-tip-local`, `phase9-tip-local`).

## How CI selects it

`scripts/aud_r4_08_prod_staging_accept.py` loads:

1. `INFRAOPS_V2381_CANDIDATE_BIND_PATH` if set (tip-local override)
2. else first `docs/v2381/*-tip-local/aud-r4-08-v2381-candidate-bind.json` with `tip_local_only=true`
3. else `docs/v2381/aud-r4-08-v2381-candidate-bind.json` (authoritative)

Staging `prod-equivalent-accept` and `tests` BUILD-002 digest check prefer tip-local when present. Exact freeze lane unchanged.

## Divergence table

| Digest | Authoritative (main / BUILD-003 PARTIAL @ `0e224e19`) | Tip-local (#37) |
|--------|------------------------------------------------------|-----------------|
| `app_py_sha256` / agent | `24a1031c…` | ``49fdbaa7…` (post UI brace sync; prior tip-local was 3fc1fd0d…)` |
| `executor_sha256` | `9664cf65…` | `9664cf65…` (same) |
| `release_content_sha256` | `aa8ef34e…` | see tip-local JSON |
| `tip_sha` | `null` | `null` |
