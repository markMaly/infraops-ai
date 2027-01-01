# Operations workspace

The operations workspace extends the existing incident lifecycle, dependency graph, adaptive recovery memory, Jira integration, and event contracts. Integration and credential management are documented in `docs/architecture/integration-management.md`. The Domov overview keeps the Personal Intelligence Center health contract and adds the workspace summary below it. It does not add a second event bus, resolver, decision engine, or incident store.

## Runtime path

Package modules live under `resolver/domain/workspace`, `resolver/application/use_cases`, `resolver/infrastructure/persistence/workspace_store.py`, and `resolver/presentation/api/operations_workspace.py`. The V2.38 upgrade flattens those modules into the generated agent and serves `/operations-workspace*` behind the existing administrator authorization gate.

Preferences are stored per authenticated user and environment. Browser `localStorage` is migrated once onto that server row. A client-supplied user id is ignored.

Workspace and integration-management SQLite helpers own their connections as context managers: they commit or roll back on exit and close the connection, including on exceptions. Callers must not use a connection after leaving its context.

## Events

Workspace changes append durable projection rows with correlation, causation, and idempotency keys, then reuse `infrastructure_event`. Duplicate keys are ignored. Consumers process in sequence order. The UI uses authenticated Server-Sent Events with a replay cursor and a snapshot event. Dashboard polling is not required for workspace updates.

## Jira knowledge

Incremental Jira synchronization is read-only. Writes remain behind `INFRAOPS_JIRA_WRITE_ENABLED`. Issue text is untrusted, redacted, and never executed. A closed ticket is not treated as verified recovery. If Jira is unavailable, local resolving continues.

Indexed Jira-derived fields are updated together, including ticket outcome. An older or undated observation cannot replace a record with a known newer update timestamp; equal timestamps are accepted to allow refreshed permissions and detail settings. This ordering does not establish a verified runtime recovery outcome.

Jira pagination retains the committed query boundary until the final page. The pending maximum update timestamp survives restart, and incomplete sessions report incomplete freshness. A legacy checkpoint containing a continuation token has no trustworthy query boundary, so migration clears that checkpoint and restarts the project from the beginning. Older completed checkpoints cannot prove that a previous interrupted sync missed nothing; operators should run a full reindex when completeness matters. Token expiry, concurrent synchronization fencing, Jira query formatting, and bounded retry remain unresolved.

The recurring-problem view suppresses stored projections no longer supported by the current detection result and hides a bound Jira problem key unless its indexed issue is accessible. Stored projection rows remain for audit. This does not yet provide atomic revocation fencing, site authorization, or redaction across other workspace surfaces and event replays. Recurrence alone does not establish a shared upstream cause or an associated failed recovery; attribution is reported as insufficient until scoped recovery and topology evidence is available. Occurrence deduplication and environment/site isolation remain unresolved.

## Safety

Adaptive recovery stays `DISABLED` by default. Stability checkpoints remain 300 and 1800 seconds. Historical success never authorizes execution. NOC mode is read-only for state-changing actions. `production_go` remains false.
