# V2.38.1 runtime namespace model (FIX-102)

## What remount does **not** claim

Package-native remount is **not** complete module isolation.  
`resolver.bootstrap.runtime_loader` loads the upgrade-chain **flattened** `app.py` /
`executor.py` into dedicated `sys.modules` names:

| Artifact | Module name |
|----------|-------------|
| Agent / Handler / workers | `infraops_v2381_agent_runtime` |
| Executor dispatch surface | `infraops_v2381_executor_runtime` |

Facades (`agent_handler`, `executor_dispatch`) wrap those modules for remount
entrypoints. That preserves full functional parity; it is **not** a rewrite into
isolated packages per feature.

## What is proven safe

1. **Dedicated module names** — never registered as bare `app` / `executor`.
2. **Incompatible multi-defs** (`_connect`, `_claim`, …) — remediated by
   `upgrade-infraops-v2381.py` qualification or fail CI via
   `scripts/v2381_namespace_collision_gates.py`.
3. **Security kickoff duplicates** — body-identical or hard-fail.
4. **`assert_runtime_namespace_safety()`** — hermetic proof over the materialized
   runtime directory (see `resolver.bootstrap.runtime_loader`).

Intentional tip shadows remain allowlisted in the collision gate (documented in
`docs/v2381/namespace-audit.json`).

Exact `f98a2ed9` is never overwritten. Production remains NO-GO until operator sign-off.
