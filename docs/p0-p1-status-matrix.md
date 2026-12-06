# P0/P1 status matrix (fix/f4-coverage-completion)

Software completeness is tracked separately from physical lab acceptance.

| Area | Software | Runtime | Deploy | Tests | Physical acceptance | Notes |
|------|----------|---------|--------|-------|---------------------|-------|
| Forward recovery lifecycle | Done | Done | Done | Done | Lab enrollment required | Terminal path now `verifying → verification_review → review_running → resolved` |
| DNS peer independence | Done | Done | Done | Done | Rotate binding hashes | `dns-redundancy-v1` contract hash changed |
| Monitoring forward (Prom/Loki/Grafana/Alloy) | Done | Done | Done | Done | Enrollment + fencing | Bootstrap readiness separate from terminal verify |
| Device fencing token isolation | Done | Done | Done | Done | Host helper installed | Ordinary writes cannot consume forward tokens |
| Operator quarantine release | Done | Done | CLI docs | Done | Operator procedure | No force-unlock; `release-forward` CLI |
| Abandoned sequence reconciliation | Done | Done | Done | Done | N/A | Quarantine retained for physical claims |
| Production rollback adapters | Explicitly empty | Status API | `/rollback-status` | Done | **Blocker for all platforms** | `PRODUCTION_ROLLBACK_ADAPTERS={}`; evidence-only starts are not restore |
| Forward incident memory | Done | Done | Done | Done | N/A | Observational only; not `verified_repair` |
| Forward training export | Done | Done | Via training export | Done | Human curation | `eligible_for_positive_review=false` |
| Jira forward publish/reconcile | Done | Done | Done | Partial | Jira credentials | Auto-close still requires `verified_repair` (forward does not insert it) |
| Multi-audit author validation | Done | Done | Done | Existing | N/A | Matches forward evidence author checks |
| Ops visibility | Done | Done | `/forward-recovery` | Done | Admin token | Sequences, quarantine, reconciliation, Jira delivery |
| Maintenance helpers (QNAP/Plex/Fibaro/WAN/Cert) | Candidates only | Gated off | Docs | Helper tests | **Required before enable** | See `docs/p0-maintenance-acceptance.md` |

## Fixed defects (this continuation)

1. Forward episodes could not leave `verification_review` (missing state-machine path to resolve).
2. Forward memory lacked topology/scenario enrichment and training export.
3. Multi-step Jira reconciliation lacked authenticated author validation.
4. No agent visibility for forward sequences / rollback readiness.
5. Ordinary fencing could previously fall through to forward tokens (prior commit).
6. DNS2 hard-dependent on DNS1 (prior commit).
7. No secure forward quarantine release (prior commit).

## Remaining physical acceptance blockers

- Registering any entry in `PRODUCTION_ROLLBACK_ADAPTERS`.
- Enabling QNAP/Plex/Fibaro/WAN/certificate helpers (`accepted=true`).
- Claiming tested rollback for MikroTik / WAN RouterOS paths.
- Live forward physical writes until fencing + enrollment acceptance on real devices.

## Production configuration requirements

- Rotate `INFRAOPS_FORWARD_RECOVERY_BINDINGS` contract hashes after DNS scenario change.
- Deploy updated agent/executor via `upgrades/upgrade-infraops-v235.py`.
- Keep `PRODUCTION_ROLLBACK_ADAPTERS` empty until lab contracts exist.
- Operator CLI: install `resolver.reconciliation_cli` with `/etc/infraops/reconciliation.json` (see `docs/operator-quarantine-release.md`).
- Admin GETs `/forward-recovery` and `/rollback-status` require `INFRAOPS_INTEGRATION_ADMIN_TOKEN`.

## Deployment readiness

Software/deploy wiring for forward recovery, fencing, quarantine release, Jira forward evidence, training export and ops snapshots is ready for staged non-production validation. Production physical writes and rollback registration remain blocked pending lab acceptance.