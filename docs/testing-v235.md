# V2.35 verification matrix

Run locally with Python 3.12:

    pip install -r requirements-integrations.txt coverage
    coverage run --source=resolver,upgrades,scripts -m unittest discover -s tests -p 'test_*.py'
    coverage report -m

The suite uses temporary databases and mocked transports. It never requires real credentials or writes to enrolled devices.

| Area | Automated checks |
|---|---|
| Upgrade and deployment | Historical upgrade chain, staged compilation, file permissions, deployment policy |
| Resolver lifecycle | Deduplication, stale events, attempt limits, health verification, crash recovery |
| Authorization | Safe/Full gate combinations, stop-file fail closed |
| Integration credentials | Encryption, profile validation, status persistence, origin/host-key pinning |
| Jira | Project scope, closure validation, disabled path, ambiguous write no replay |
| AI | Backend selection, budget rejection, response validation, local probe |
| Infrastructure | Topology parsing, freshness, graph confidence, changes, drift, combined retrieval |
| Learning | Verified proof, ambiguous outcome exclusion, context bounds |
| Watchdog | Terminated thread restart and cooldown |

CI publishes coverage as a diagnostic baseline, not a claim of full coverage. Embedded runtime code and historical upgrade fixtures may not be attributed to their original source paths by coverage.py.

Outstanding acceptance tests requiring the actual installed executor and a dedicated test environment: real device API contracts, rollback for each runbook, Full Auto without individual approval, unified emergency stop for all executor write paths, Grafana webhook end-to-end, live Jira lifecycle, local model inference. Do not exercise these on production without explicit approval.

Coverage regression floor: 64% across the existing full source set, including historical modules. This is the verified baseline, not the target. Raise it incrementally as real tests pass. New failure matrices cover write gates, rollback outcomes, RouterOS read projection and filesystem safety, Jira HTTP contracts and local/cloud transport privacy. All network and device calls are mocked.
