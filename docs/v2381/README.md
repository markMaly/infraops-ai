# V2.38.1 production release (package remount)

Repo-canonical namespace audit, remount helpers, and collision gates for the V2.38.1 final blockers PR.

- `namespace-audit.json` / `namespace-audit.md` — FIX-97 seed, repo-canonical (no absolute Cursor paths)
- `evidence/` — CI remount image + **mandatory** prod-container E2E + Trivy (never overwrites Exact `f98a2ed9`)
- `prod-equivalent-accept-remount.md` — why `agent_sha_drift` vs Exact is expected on remount PRs (do **not** rebind Exact)
- `runtime-namespace-isolation.md` — FIX-102: remount is dedicated flatten load, not complete module isolation

Operator GO/NO-GO report lives in the Project store: `docs/v2381/production-go-nogo.md`.
