# Deployment runbook (staging / RC only)

## Hard rules

- Do **not** merge PR #3 to `main` without explicit operator approval (main may auto-deploy to production NUC).
- Do **not** enable production write adapters, rollback registry entries, or Malachov writes.
- Prefer observe-only / read-only acceptance first.

## Staging checklist

1. Deploy branch artifact to an isolated host (not production NUC).
2. Configure secrets via operator config / encrypted credential store only.
3. Run schema migration against a restored anonymized snapshot; verify AUTOINCREMENT high-water marks.
4. Confirm Emergency Stop file + UI stop both deny writes.
5. Enable collectors (`m69`) and scrape Prometheus; validate Grafana `m69-stability` panels.
6. Rotate forward bindings to `dns-redundancy-v2` in staging only.
7. Exercise `release-forward` and `release-dns` against synthetic ledgers (never against live DNS history without stop/quiescence).
8. Record CI green SHA identical to deployed artifact.

## Startup checks

- SQLite integrity / WAL readable
- Executor stop inactive only when intentionally resumed
- Worker heartbeats present
- No unexpected quarantine claims
- Jira outbox not replaying historical intents
