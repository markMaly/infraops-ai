# V2.38.1 production release (package remount)

Repo-canonical namespace audit, remount helpers, and collision gates for the V2.38.1 final blockers PR.

- `namespace-audit.json` / `namespace-audit.md` — FIX-97 seed, repo-canonical (no absolute Cursor paths)
- `evidence/` — CI remount image + Trivy outputs (never overwrites Exact `f98a2ed9`)

Operator GO/NO-GO report lives in the Project store: `docs/v2381/production-go-nogo.md`.
