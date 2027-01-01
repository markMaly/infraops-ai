# Operations workspace

The operations workspace extends the existing incident lifecycle, dependency graph, adaptive recovery memory, Jira integration, and event contracts. Integration and credential management are documented in `docs/architecture/integration-management.md`. The Domov overview keeps the Personal Intelligence Center health contract and adds the workspace summary below it. It does not add a second event bus, resolver, decision engine, or incident store.

## Runtime path

Package modules live under `resolver/domain/workspace`, `resolver/application/use_cases`, `resolver/infrastructure/persistence/workspace_store.py`, and `resolver/presentation/api/operations_workspace.py`. The V2.38 upgrade flattens those modules into the generated agent and serves `/operations-workspace*` behind the existing administrator authorization gate.

Preferences are stored per authenticated user and environment. Browser `localStorage` is migrated once onto that server row. A client-supplied user id is ignored.

## Events

Workspace changes append durable projection rows with correlation, causation, and idempotency keys, then reuse `infrastructure_event`. Duplicate keys are ignored. Consumers process in sequence order. The UI uses authenticated Server-Sent Events with a replay cursor and a snapshot event. Dashboard polling is not required for workspace updates.

## Jira knowledge

Incremental Jira synchronization is read-only. Writes remain behind `INFRAOPS_JIRA_WRITE_ENABLED`. Issue text is untrusted, redacted, and never executed. A closed ticket is not treated as verified recovery. If Jira is unavailable, local resolving continues.

Indexed Jira-derived fields are updated together, including ticket outcome. An older or undated observation cannot replace a record with a known newer update timestamp; equal timestamps are accepted to allow refreshed permissions and detail settings. This ordering does not establish a verified runtime recovery outcome.

## Safety

Adaptive recovery stays `DISABLED` by default. Stability checkpoints remain 300 and 1800 seconds. Historical success never authorizes execution. NOC mode is read-only for state-changing actions. `production_go` remains false.
