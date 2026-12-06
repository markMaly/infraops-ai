# P0/P1 status matrix (fix/bug-201-202-forward-quarantine)

Software completeness is tracked separately from physical lab acceptance. Columns: Software / Runtime / Deploy / Physical.

| Area | Software | Runtime | Deploy | Tests | Physical acceptance | Notes |
|------|----------|---------|--------|-------|---------------------|-------|
| Forward recovery lifecycle | Done | Done | Done | Done | Lab enrollment required | Terminal path + quarantine until operator_released |
| DNS peer independence | Done | Partial | Pending bind rotate | Done | Rotate to `dns-redundancy-v2` | v1 hash preserved; v2 peer selection + degraded |
| Continuous inspection | Done | Partial | Flag gated | Done | Enrolled transport + site keys | Site-scoped schedule/latest; evidence-backed resolve; legacy target-only quarantined |
| WAN probe freshness | Done | Advisory | Flag gated | Done | Live probes | Max age + skew; same dest≠multi-dest |
| Worker live feeds | Done | Partial | Inject gated | Done | Live adapters pending | `None` without TEST_INJECT; production forbids inject |
| PWA authenticated HTML | Done | Done | Deploy ui/ | Browser pending | — | Public offline.html shell only; `/` never cached |
| Evidence / eligibility gates | Done | Done | Done | Done | N/A | Stop unknown fail-closed; enrollment physical_acceptance |
| MikroTik mgmt/port/PoE | Acceptance-gated + fail-closed RPC stubs | Advisory until lab apply | Off | Done | Enrollment + write-acceptance + CRS328 drill | Stubs always block until lab-wired apply |
| Zyxel / WAN / Multi-WAN | Done advisory | Advisory | Off | Done | Nebula + V10 preserve | Unknown≠outage; independent probes |
| Monitoring forward (Prom/Loki/Grafana/Alloy) | Done | Done | Done | Done | Enrollment + fencing | Bootstrap readiness separate from terminal verify |
| Device fencing token isolation | Done | Done | Done | Done | Host helper installed | Forward token exact step/op/start-only |
| Operator quarantine release | Done | Done | CLI docs | Done | Operator procedure | No force-unlock; `release-forward` CLI |
| Abandoned sequence reconciliation | Done | Done | Done | Done | N/A | Exclude-before-LIMIT; blocked-with-token |
| Remote site agent | HMAC + anti-replay (observed/nonce) | Writes **NO-GO** | — | Done (obs) | Secret + enrollment | Prod POST ingest still pending; writes never auto-replayed |
| Production rollback adapters | Explicitly empty | Status API | `/rollback-status` | Done | **Blocker for all platforms** | `PRODUCTION_ROLLBACK_ADAPTERS={}` |
| Forward incident memory | Done | Done | Done | Done | N/A | Observational only; not `verified_repair` |
| Forward training export | Done | Done | Via training export | Done | Human curation | `eligible_for_positive_review=false` |
| Jira forward publish/reconcile | Done | Done | Done | Partial | Jira credentials | Auto-close still requires `verified_repair` |
| Multi-audit author validation | Done | Done | Done | Existing | N/A | Matches forward evidence author checks |
| Ops visibility | Done | Done | `/forward-recovery` | Done | Admin token | Sequences, quarantine, reconciliation, Jira delivery |
| PWA shell | Done | Done | Done | Static | — | Owned jarvis-shell caches only |
| Operator config UI | Done (typed overlay) | Partial | Deploy agent | Done | Secrets write-only | Settings → flags/enrollments + smart derive; not free-form env |
| UI contract / mobile | Narrow CSS done | Done (hermetic) | — | Viewport matrix | Optional device soak | BUG-234 software fixed |
| Maintenance helpers (QNAP/Plex/Fibaro/WAN/Cert) | Candidates only | Gated off | Docs | Helper tests | **Required before enable** | See `docs/p0-maintenance-acceptance.md` |
| Bytecode hygiene | Done | N/A | N/A | `git ls-files` | N/A | BUG-207 |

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

**Software GO for staged non-production validation** of fencing, quarantine, DNS peer v2, inspection gates, and advisory collectors.

**Production physical writes: NO-GO** until:
- Lab enrollment + fencing acceptance on real Bernolákovo/Malachov devices
- Malachov remote write authority (observations HMAC only; writes stay NO-GO)
- Live CRS328 PoE/port apply path replacing fail-closed stubs + attestation drill
- DNS forward bindings rotated to `dns-redundancy-v2`
- Operator quarantine release drill with real stop/quiescence

Green unit coverage is necessary but not sufficient for production.