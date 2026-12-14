# V2.38.1 production release (package remount)

Repo-canonical namespace audit, remount helpers, collision gates, and **independent-review acceptance** for the V2.38.1 final blockers PR (#27).

## Independent review (start here)

- [`production-go-nogo.md`](production-go-nogo.md) — dual Merge / Production Deploy verdicts + FIX-131…134
- [`runbooks/nuc-deploy-v2381-remount.md`](runbooks/nuc-deploy-v2381-remount.md) — NUC cutover / rollback (**docs only**)
- CI artifact **`v2381-tested-docker-archive`** — exact tested `docker save|gzip` + bind JSON (never a rebuilt substitute)

## Also in this tree

- `namespace-audit.json` / `namespace-audit.md` — FIX-97 seed, repo-canonical
- `evidence/` — CI remount image + **mandatory** prod-container E2E + Trivy + tested archive (gitignored blobs; see `evidence/README.md`)
- `prod-equivalent-accept-remount.md` — why `agent_sha_drift` vs Exact is expected (do **not** rebind Exact)
- `runtime-namespace-isolation.md` — remount is dedicated flatten load, not complete module isolation

Production deploy remains **NO-GO** until explicit operator sign-off. Exact `f98a2ed9` stays frozen.
