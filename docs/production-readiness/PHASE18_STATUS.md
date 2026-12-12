# Phase XVIII status — Final RC Audit and Direct NUC Deployment Prep

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Audited HEAD (baseline):** `4c19850566b90b83a3682fa70e9b070530d1d1de`  
**Release:** V2.37  
**Feature freeze:** no new features · no merge · no deploy · no physical  
**Updated:** 2026-12-09 Europe/Bratislava

## Verified baseline (audited tip `4c19850`)

| Metric | Value |
|--------|-------|
| Commits / files / +lines (PR aggregate at audit) | 399 / 577 / 47,207 |
| Main tests | 2178 ran · 2176 passed · 0 failed · **2 skipped** |
| Mandatory artifact acceptance | 11/11 PASS |
| Statement / combined coverage | 74.1% / 71% |
| Enrollment+worker / readiness+contracts | 96% / 73% |

### CI evidence on `4c19850`

| Workflow | Run | Conclusion |
|----------|-----|------------|
| Resolver tests | [48360429618](https://github.com/markMaly/infraops-ai/actions/runs/48360429618) | **success** |
| Release security audit | [48360429496](https://github.com/markMaly/infraops-ai/actions/runs/48360429496) | **success** |
| Staging acceptance | [48360429541](https://github.com/markMaly/infraops-ai/actions/runs/48360429541) | **success** |
| M6.9 Stability | [48360429504](https://github.com/markMaly/infraops-ai/actions/runs/48360429504) | **success** (smoke + monitoring-rules; `extended` skipped — workflow_dispatch-only) |

M6.9 smoke ≠ 72h soak. Full 72h **not completed**.

### Exact two skipped tests (main suite)

| Test | Reason |
|------|--------|
| `tests/test_dns_zone_sync_review.py` | `@unittest.skipUnless(find_spec("dns"))` — dnspython optional |
| `tests/test_long_soak.py` | `@unittest.skipUnless(INFRAOPS_SOAK_SECONDS)` — explicit long-soak opt-in; CI smoke uses separate M6.9 job |

Mandatory artifact job sets `INFRAOPS_REQUIRE_ARTIFACT_CI=1` and **must not** silent-skip.

## Confirmed software defect closed in Phase XVIII

| ID | Defect | Fix |
|----|--------|-----|
| PR18-AUD-001 | `close_incident` validated reservation + verification but **not** execution claim / journal consistency | Require `recovery_execution_claims.state=resolved` matching incident/generation/target/dispatch + terminal journal `resolved` with `outcome=verified_automatic_repair`; reject corrupted/inconsistent evidence |
| PR18-AUD-002 | Evidence contract ambiguity (dict vs scalar) | Document + enforce: `observed_state` = structured dict; `expected_state` = scalar `"healthy"` |
| PR18-NUC-001 | Inventory omitted host/platform/pending/stop/claim projections | Expand `scripts/nuc_discovery.py` schema 2 (no secrets) |
| PR18-JIRA-001 | WireMock reopen ≡ transition (no id discrimination) | Distinct bodyPatterns for transition id `11` (reopen) vs `31` (resolve) |

## Verification evidence contract (ack-only)

Closure acknowledgement is **read-only and idempotent**. It never transitions case phase, never writes Jira/learning.

Required consistent terminals:

1. `resolver_cases` generation + `phase=resolved`
2. Matching `recovery_reservations` (`completed`, peer reservations completed/denied)
3. `recovery_execution_claims` (`resolved`, same incident/generation/target/dispatch)
4. `recovery_execution_journal` latest `resolved` detail with `verified_automatic_repair`
5. Single `recovery_verification` row: structured healthy `observed_state`, scalar `expected_state="healthy"`, `outcome=passed`, `source=staging_http_probe`
6. Resource identity (`verification.resource == reservation.target`)
7. Dispatch identity (SHA-256)

## Authority / rollback / multi-step / enrollment (audit)

| Area | Result |
|------|--------|
| Staging `execute_recovery` authority path | Wired: authority → claim → mutate → independent verify → finalize |
| v237 safety embed | Reaches production write authority boundary via adapters; registries empty |
| Software rollback contracts | Verified repairs stay applied; rollback only confirmed failure; uncertain → reconciliation; revoked enrollment blocks |
| Lab multi-step DNS→app | Staging-gated; synthetic fence rejected |
| Enrollment lifecycle | Isolated store; `PRODUCTION_ROLLBACK_ADAPTERS` / `PRODUCTION_MULTI_STEP_PLANS` remain `{}` |
| Jira | HTTP outbox + WireMock lifecycle improved; `jira=null` still **not** full live acceptance |

## Adapter capability honesty (operator estate)

See `ADAPTER_MATRIX.md`. Summary: read/monitor widely implemented; **production writes / Mode 1 auto-recovery remain NO-GO** for MikroTik/QNAP/Malachov/physical; systemd/Docker/config software contracts enrollment-gated; stubs ≠ completed adapters.

## Decisions

| Gate | Decision |
|------|----------|
| Software installation readiness (CI + contracts) | **CONDITIONAL GO** pending tip CI after Phase XVIII fix |
| Automatic recovery Mode 1 | **NO-GO** |
| Live hardware / physical writes | **NO-GO** |
| Merge to `main` | **NO** |
| NUC deploy this assignment | **NO** (commands prepared only) |
| 72h stability | **NOT RUN** |

## NUC read-only inventory (SSH; do not invent results)

```bash
ssh operator@192.168.7.25 'python3 -B /opt/infraops-auto/scripts/nuc_discovery.py' | tee /root/infraops-nuc-inventory.json
```

Discovers (schema 2): Ubuntu/os-release, arch, Python, memory, disk, checkout HEAD, signers path existence, deploy config path projections, timer/unit states, process identities (argv redacted), pending marker, Emergency Stop boolean readability, DB claim/reservation counts — **never** secrets.

## Direct production deploy commands (DO NOT RUN here)

Follow `DEPLOYMENT_RUNBOOK.md` + `DEPLOYMENT_TOOLING_BOOTSTRAP.md`. Ordered summary:

1. Inventory (above)  
2. Stop auto-deploy timer before tooling bootstrap: `systemctl stop infraops-auto-deploy.timer infraops-auto-deploy.service`  
3. Verify signers path matches unit (`/etc/infraops-allowed-signers`)  
4. `git fetch` + pin `CANDIDATE` to authorized SHA  
5. `release_authorization.py write --scope software_install_only` (`physical_writes=false`)  
6. `m610_deployment_readiness.py` / `deploy.py --preflight-only` → require `decision=GO`  
7. Interactive `deploy.py --apply` (type `DEPLOY <full-sha>`) — verified backup + install  
8. `production_readiness.py` post-install (artifact digests + process identity; `/ready` required)  
9. Recovery operation acceptance remains separate from software install  

## Application rollback

See `ROLLBACK_RUNBOOK.md`. Preserve ledgers; never blind-overwrite newer safety DB; engaged Emergency Stop compatible with software install but must not be auto-cleared.

## Coverage gates (unchanged)

- Global `--fail-under=70`
- Enrollment + worker `--fail-under=95`
- Readiness + contracts `--fail-under=70`
- Aim: ≥85% statements / ≥95% safety-critical (progress, not claimed)

## Explicitly not claimed

- Live NUC inventory results  
- Live Jira SaaS acceptance  
- 72h soak PASS  
- Non-empty production rollback/multi-step registries  
- Merge / deploy / physical ops  
