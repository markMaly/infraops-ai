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

Indexed Jira-derived fields are updated together, including ticket outcome. An older or undated observation cannot replace a record with a known newer update timestamp. Equal timestamps may refresh detail and permission fields, but they cannot replace a stored status with a conflicting status. This ordering does not establish a verified runtime recovery outcome.

Jira pagination retains the committed query boundary until the final page. The pending maximum update timestamp survives restart, and incomplete sessions report incomplete freshness. A legacy checkpoint containing a continuation token has no trustworthy query boundary, so migration clears that checkpoint and restarts the project from the beginning. Query timestamps are formatted for Jira JQL. An expired continuation token restarts from the committed boundary. Concurrent synchronization is fenced with a project lease. Rate-limit responses honor retry backoff without advancing the committed watermark. Equal update timestamps may refresh detail and permission fields, but they cannot replace a stored status with a conflicting status.

The recurring-problem view suppresses stored projections no longer supported by the current detection result and hides a bound Jira problem key unless its indexed issue is accessible. Recurrence is scoped by service, site, and environment. Repeated observations of the same incident or Jira key count once. Occurrences outside the configured window are ignored. Permission revocation marks project issues inaccessible in one transaction and the view immediately stops treating those issues as supporting evidence.

Workspace HTTP handlers require a verified request identity. Preferences, search, timeline, chat, and SSE snapshots are scoped to that identity. There is no shared authenticated-administrator fallback.

Workspace domain events are published through the existing SQLite Event Bus. Occurrence identity keeps HEALTHY → DEGRADED → HEALTHY as distinct events, and replaying the final occurrence does not duplicate effects.

Dashboard GET reads projections and optional L1/L2 cache. Recurring-problem detection on the read path does not persist or publish. Cache invalidation is event-driven; TTL is a fallback. Redis is optional. SSE clients share one notification hub and do not drain projections while idle. Staging Prometheus scrapes the authenticated agent `/metrics` endpoint, which now includes workspace cache counters used by the Grafana cache dashboard. The production UI is the React console built by `scripts/build_ui.py`; Node.js is required only at build time. Screen parity is listed in `docs/architecture/console-parity.md`. Browser axe, visual, and Web Vital checks are `scripts/console_browser_quality.py`. Committed visual baselines are compared by `scripts/console_visual_baseline.py`. Dashboard summary reuses one incident load for ranking and recurring-problem detection, including resolved incidents that still fall inside the recurrence window. If the acceptance gallery replaces `#main` for the skeleton capture, the console remounts so the degraded home view shows the unhealthy and degraded honesty copy again.

## Safety

Incident intelligence reuses `correlate_open_incidents`, `rca_assess`, recovery memory, Jira search, and the existing decision rules. `/operations-workspace/intelligence` is advisory. Temporal proximity alone does not merge independent critical failures. Operators may merge, split, or reopen clusters; those overrides keep every alert and do not add a second correlator. Investigation collects live evidence from existing incident, health, recovery, and Jira stores and marks missing collectors unavailable. Recovery ranking uses verified success rate, sample size, context, recency, duration, recurrence, risk, and rollback, and a small sample stays LIMITED. Suggested runbooks stay non-executable until review, and approval still does not grant execution. Authorized Jira postmortem publication is idempotent and stays behind `INFRAOPS_JIRA_WRITE_ENABLED`. Autonomy aliases OBSERVE, RECOMMEND, ASSISTED, AUTO_SAFE, and AUTO_POLICY map onto DISABLED, SHADOW, and ENFORCED and do not grant execution.

Adaptive recovery stays `DISABLED` by default. Stability checkpoints remain 300 and 1800 seconds. Historical success never authorizes execution. NOC mode is read-only for state-changing actions. `production_go` remains false.
