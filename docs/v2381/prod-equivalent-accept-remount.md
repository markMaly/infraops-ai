# Prod-equivalent accept vs remount PRs (FIX-101)

**Exact image:** `sha256:f98a2ed9…` remains the frozen NUC bind. Remount / V2.38.1 parity PRs **must not** rebind Exact to paper over drift.

## Observed CI behaviour

`prod-equivalent-accept` (AUD-R4-08) regenerates the V2.38 flatten agent and compares digests to the Exact bind:

```
agent_sha_drift:generated=<tip-chain> bind=b838674e…   # Exact agent
```

On tip `7c6128d` / FIX-101 (#27) this failure is **expected** for non-Exact remount work:

| Lane | Expected vs Exact agent `b838674e…` |
|------|--------------------------------------|
| Exact freeze verification | Must match (or explicit Exact rebuild approval) |
| Remount / package-native PRs | Drift is **normal** — remount ships `/app/runtime` + `resolver/` packages, not Exact flatten bytes |

Executor pin drift (`8017fc96…` vs tip-generated) follows the same rule.

## Remount-aware path (needed — not Exact rebind)

The gate should grow an explicit remount mode that:

1. Still records Exact bind digests for audit.
2. Does **not** require `generated == Exact` when `INFRAOPS_ACCEPT_MODE=remount` (or PR path is remount).
3. Instead verifies remount evidence: `docs/v2381/evidence/v2381-remount-image-evidence.json` with `overwrites_f98a2ed9=false`, `docker.built=true`, and image id ≠ Exact.
4. Continues to fail closed on Exact overwrite attempts.

Until that mode exists, `prod-equivalent-accept` red on remount PRs is a **known non-GO signal for Exact cutover**, not a license to retag Exact. Production remains **NO-GO**; no NUC apply.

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
