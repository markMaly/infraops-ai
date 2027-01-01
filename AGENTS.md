# Agent instructions

Read `docs/architecture/ARCHITECTURE.md` before changing architecture, naming, generated runtime, or migrations. Operations workspace behavior is documented in `docs/architecture/operations-workspace.md`. This file adds permanent working rules. It does not authorize production deployment, live infrastructure changes, or merge.

## Rules

1. Inspect existing implementations before creating new modules.
2. Reuse existing domain contracts and services.
3. Do not introduce version-based filenames for ordinary source code or tests.
4. Do not use ticket IDs, audit IDs, or phase IDs as permanent source filenames.
5. Do not create report files for every development iteration.
6. Place application logic in the appropriate architectural layer.
7. Do not expand `resolver/runtime.py` unnecessarily.
8. Do not create duplicate business logic.
9. Verify both package and generated runtime.
10. Preserve all applicable safety and authorization mechanisms.
11. Ensure every feature is connected to its actual runtime entrypoint.
12. Update existing documentation before creating additional documentation.
13. Add meaningful regression tests for defects.
14. Do not claim completion based solely on helper functions, mocks, or documentation.
15. Keep infrastructure changes backward compatible unless an explicit migration is provided.

## Architecture

Domain rules live under `resolver/domain` and must not import SQLite, HTTP clients, UI, or deployment tooling. Application use cases live under `resolver/application`. Persistence, collectors, and device adapters live under `resolver/infrastructure`. API mapping lives under `resolver/presentation`. Bootstrap wires concrete dependencies.

`resolver/runtime.py` coordinates the generated runtime. New business rules belong in domain or application modules. Compatibility re-exports may remain temporarily; new callers use the canonical module.

## Naming

Python modules and packages use lowercase `snake_case`. Functions use `snake_case`. Classes use `PascalCase`. Constants use `UPPER_SNAKE_CASE`. Ordinary source, test, and documentation names describe responsibility. Versioned names are reserved for migrations, public API contracts, compatibility adapters, historical upgrade scripts, and release artifacts.

## Documentation

Permanent docs use lowercase kebab-case and one subject per document where practical. Update an existing subject document before adding another. Temporary investigation notes belong in the pull request, CI artifacts, or issue tracking. Do not delete required historical or compliance evidence.

## Tests

Keep tests discoverable by `unittest`. Do not depend on execution order. Do not weaken assertions to obtain a green run. Characterize behavior before extracting a module, then verify package imports and the generated agent.

## Generated runtime

The supported upgrade chain flattens modules and strips package imports. Embedded modules must define globally unique symbols, or share one implementation. Do not disable namespace validation or allowlist unexplained collisions. Update a reviewed hash only after inspecting the intentional semantic change.

## Migrations and safety

Schema changes are idempotent where applicable, tested on a populated database, and safe to restart. Do not rename persisted tables without a tested migration. Preserve Emergency Stop, quarantine, enrollment, and independent verification. Adaptive recovery defaults to `DISABLED`. Production authorization remains false unless a separate authorized release says otherwise.

## Commits

Keep functional fixes separate from mechanical moves when practical. Do not hide behavior changes inside a rename.
