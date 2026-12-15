# Prod-equivalent accept vs remount PRs (FIX-101)

**Exact image:** `sha256:f98a2ed9…` remains the frozen NUC bind. Remount / V2.38.1 parity PRs **must not** rebind Exact.

## Dual immutable lanes (AUD-R4-08)

Staging `prod-equivalent-accept` runs **two hard-fail lanes** (no continue-on-error, no skipped accept stages on PASS):

| Lane | Purpose | Bind | Generator |
|------|---------|------|-----------|
| `exact-freeze` | Frozen V2.38 Exact validation | `docs/aud-r2-02-production-image-digest.json` (`f98a2ed9` / `b838674e…`) | Does **not** tip-regenerate into Exact |
| `v2381-hotfix` | V2.38.1 hotfix candidate full accept | `docs/v2381/aud-r4-08-v2381-candidate-bind.json` (authoritative); optional tip-local via `INFRAOPS_V2381_CANDIDATE_BIND_PATH` | `generate_release_agent_v2381()` (independent of Exact) |

### Exact freeze

Validates Exact bind + `docs/evidence/exact-f98a2ed9/` identity pack + SBOM pin. Confirms remount/hotfix binds never claim Exact overwrite. Tip regenerate drift vs Exact is **expected** and is **not** papered over by rebinding Exact.

### V2.38.1 hotfix candidate

1. Load V2.38.1 candidate bind (agent/executor SHAs ≠ Exact). Feature tips may set `INFRAOPS_V2381_CANDIDATE_BIND_PATH` to a tip-local bind (see `docs/v2381/phase3-tip-local/`); that does **not** rewrite the authoritative release bind.
2. Generate V2.38.1 twice → deterministic hash proof.
3. Verify generated SHAs match candidate bind (SHA verification stays on).
4. Build managed Chainguard image; tip-rebind of **image Id** allowed only when payload SHAs match.
5. Run full accept stages (probe, SSO, UI/webhook, recovery, production fail-closed).
6. SBOM (CycloneDX) + Trivy HIGH/CRITICAL scan + content-addressed signed attestation.
7. Evidence: `aud-r4-08-v2381-hotfix-evidence.json` (+ SBOM/Trivy/attestation). `skipped_count` must be `0` on PASS.

Exact `f98a2ed9` is never overwritten. Production remains **NO-GO**; no NUC apply.

### Phase 3 tip-local bind divergence (draft #31)

| Digest | Authoritative (main / BUILD-003 Final PASS @ `0e224e19`) | Tip-local (`docs/v2381/phase3-tip-local/`, CPython 3.12.3) |
|--------|------------------------------------------------------|-------------------------------------------|
| `app_py_sha256` | `24a1031c…` | `f039bbec…` |
| `executor_sha256` | `9664cf65…` | `9664cf65…` |
| `release_content_sha256` | `aa8ef34e…` | `f7ae5034…` |

BUILD-003 evidence on main tip stays authoritative. Tip-local bind is draft-PR CI only; do not merge tip-local digests over release-bind artifacts.

## Observed historical CI behaviour (pre dual-lane)

```
agent_sha_drift:generated=<tip-chain> bind=b838674e…   # Exact agent
```

That failure meant tip V2.38 regenerate ≠ Exact — correct for remount tips. Dual lanes replace “force Exact match on tip” with separate Exact freeze + V2.38.1 candidate accept.

## FIX-107…120 remount acceptance (PR #27)

Mandatory `scripts/v2381_prod_container_e2e.py` now requires:

- Authenticated monitoring HTTP **200** + Prometheus schema; Grafana `/health/inventory` schema
- Functional JARVIS UI markers/assets/API (not response length)
- Canonical E-Stop in `resolver_settings` **and** filesystem marker (missing ≠ pass)
- Full agent+executor namespace audit via `assert_runtime_namespace_safety`
- Root-owned propose.sock + POSIX ACL; agent mounts sock dir **read-only**; restart + unauthorized peer
- Isolated SQLite copies for configured vs misconfigured Cloudflare instances
- Strict collision classification (`docs/v2381/namespace-collision-classifications.json`); unknown divergent fails CI; all three qualified connectors
- FIX-118: reviewed collisions pinned to semantic AST hashes; hash drift fails CI; PROFILES proven via package modules
- Exact E-Stop RPC JSON `{"error":"emergency_stop_or_quarantine"}`; mock mutation adapter never invoked
- Live mock Grafana/Prometheus/MikroTik inventory collection (not seed-only)
- Remount Playwright suite (`tests/test_v2381_remount_playwright.py`) with FIX-119 strict auth roles and FIX-120 functional nav/settings/mobile
- Immutable remount image evidence (`image_id` ≠ Exact); `production_go` stays false

## Related

- Store GO/NO-GO: Project `docs/v2381/production-go-nogo.md`
- Remount evidence job: `v2381-remount-image` in `.github/workflows/resolver-tests.yml`
- V2.38.1 candidate bind: `docs/v2381/aud-r4-08-v2381-candidate-bind.json` (authoritative)
- Phase 3 tip-local bind (draft #31 only): `docs/v2381/phase3-tip-local/`
