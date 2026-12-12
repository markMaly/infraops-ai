# Bug-hunt remediation log (continuation)

Branch: `fix/bug-201-202-forward-quarantine` (continues PR work from `fix/f4-coverage-completion` / e7f7767).
HEAD: see latest push on `fix/bug-201-202-forward-quarantine`.

## 2026-12-06 — Deep audit residual sweep

| ID | Pri | Fix | Status |
|----|-----|-----|--------|
| REM-009 | P0 | Forward resume covers `operation=NULL` crash window + degraded sequences; worker_restart parity | Fixed |
| REM-010 | P0 | Busy/uncertain/blocked forward ticks hold (no escalate); degraded terminal holds on unsafe claims | Fixed |
| REM-011 | P0 | CI commit fail-closed when `resolver_settings` table missing/invalid | Fixed |
| REM-012 | P1 | MultiWAN / management-path / 13 collectors return durable snapshot on same-second skip | Fixed |
| REM-013 | P1 | PoE group claims expire on cooldown/recovery; advisory claims no longer burn attempts | Fixed |
| AUD-040 | P1 | Management-path worker CHANGE/STATUS only via TEST_INJECT (`live_payload_or_skip`) | Fixed |
| AUD-041 | P2 | Wi-Fi RF client density ≠ congestion; channel advice needs util+retries | Fixed |
| AUD-042 | P2 | Peer observed-healthy ledger never observes under write lock | Fixed |
| RES-001 | P0 | Resume holds `terminal_review` crash window (no escalate) so finalize can finish | Fixed |
| RES-002 | P1 | Forward `claimed` status holds dispatching like busy | Fixed |
| RES-003 | P1 | Watchdog escalate uses phase CAS | Fixed |
| RES-004 | P1 | Healthy peers count without write-acceptance flicker → no false degrade | Fixed |
| RES-005 | P1 | Forward deadline skips escalate for terminal_review/degraded/completed | Fixed |
| RES-006 | P1 | Wi-Fi RF enrollment matches Zyxel device or site_id | Fixed |
| RES-007 | P1 | Non-actionable Zyxel invalidates prior RF advice | Fixed |
| RES-008 | P1 | Snapshot quarantine uses AUD-005 `forward_recovery_quarantine` | Fixed |
| RES-009 | P2 | SW `cache.put` awaited | Fixed |
| RES-010 | P2 | Degraded terminal observe floor uses last step stamp | Fixed |
| ENV-001 | P1 | Gate remaining OBS/PAYLOAD workers behind TEST_INJECT (drift/router/cross-site/NUC/remote/diag/sim/memory/offline/platform/personal) | Fixed |
| ENV-002 | P1 | PoE worker no longer fabricates attempts/groups from env | Fixed |
| NEW-001 | P1 | Resume holds completed/degraded forward in review_running (no escalate) | Fixed |
| NEW-002 | P1 | Forward `identity_conflict`/`case_changed` hold like uncertain | Fixed |
| NEW-003 | P1 | Deadline skip also covers claimed/uncertain/blocked/pending | Fixed |
| NEW-004 | P1 | Voice utterance/diagnostic gated by TEST_INJECT | Fixed |
| NEW-005 | P1 | Briefing findings/seen + backlog signals gated by TEST_INJECT | Fixed |
| NEW-006 | P2 | Non-actionable/stale Wi-Fi RF clears recommendations | Fixed |
| NEW-008 | P2 | HDHomeRun always uses live_payload_or_skip | Fixed |
| NEW-009 | P2 | PoE claim expiry runs without live observations | Fixed |
| NEW-010 | P2 | CI evaluate trusts schedule CAS (no interval double-skip) | Fixed |

## 2026-12-06 — Follow-up defect sweep

| ID | Pri | Fix | Status |
|----|-----|-----|--------|
| AUD-029 | P0 | Empty TEST_INJECT `{}` no longer becomes truthy via `_provenance` alone | Fixed |
| AUD-030 | P0 | Continuous inspection polling slots claimed atomically (CAS on `next_due`) | Fixed |
| AUD-031 | P0 | CI incident commit blocked unless `emergency_stop is False` | Fixed |
| AUD-032 | P1 | Diagnostic/eligibility workers require substantive incident+evidence payloads | Fixed |
| AUD-033 | P1 | Upgrade embeds/serves `/offline.html` for SW public shell | Fixed |
| REM-001 | P0 | Degraded DNS terminal closes observationally without requiring finalization | Fixed |
| REM-002 | P0 | Startup resumes verifying when forward finalization already completed | Fixed |
| REM-003 | P1 | CI site migration drops leftover `*_legacy` before rename | Fixed |
| REM-004 | P1 | Hollow check samples (`{}`) cannot wipe durable CI evidence | Fixed |
| REM-005 | P1 | Wi-Fi RF unknown≠outage; collect requires Zyxel `actionable` | Fixed |
| REM-006 | P1 | DNS peer `accepted` missing defaults fail-closed | Fixed |
| REM-007 | P1 | WAN same-second collect returns durable snapshot | Fixed |
| REM-008 | P2 | Technitium collect always returns explicit result | Fixed |

## 2026-12-06 — AUD-001–028 deep audit remediation

| ID | Pri | Fix | Status |
|----|-----|-----|--------|
| AUD-001 | P0 | Named `forward_step_tokens` INSERTs; 5→7 column migration + concurrent init tests | Fixed (software) |
| AUD-002 | P0 | Continuous inspection schedule/latest composite `(site,target)`; legacy rows quarantined | Fixed (software) |
| AUD-003 | P0 | Resolve requires `evidence is True` + fresh observation newer than case/repair | Fixed (software) |
| AUD-004 | P0 | CI close refuses active write phases/reservations/tokens; CAS lifecycle helper | Fixed (software) |
| AUD-005 | P0 | Degraded quarantine only releases when every claim maps to verified/observed_healthy | Fixed (software) |
| AUD-006 | P0 | `dns-redundancy-v2` resolving admits when any peer adapter is accepted | Fixed (software) |
| AUD-007 | P0 | WAN probe max age / future skew / monotonic stream; stale snapshots fail closed | Fixed (software) |
| AUD-008 | P0 | `live_payload_or_skip` returns `None` without inject; collects report unavailable | Fixed (software) |
| AUD-009/019/020 | P0/P1 | Public `offline.html` shell; no authenticated `/` cache; owned-cache fallback | Fixed (software) |
| AUD-010 | P1 | Same destination across WANs ≠ independent per-WAN outage proof | Fixed (software) |
| AUD-013 | P1 | Polling budget uses `ceil(3600/interval)` | Fixed (software) |
| AUD-017 | P1 | Per-check resolve ignores aggregate `incident_candidate` | Fixed (software) |
| AUD-021 | P1 | TEST_INJECT forbidden when `INFRAOPS_DEPLOYMENT/ENV=production` | Fixed (software) |
| AUD-022 | P1 | Legacy NULL logical_step/operation preserved; never inferred for auth | Fixed (software) |
| AUD-011/012 | P1 | Shared `telemetry_validation` strict bool/metric helpers; Multi-WAN rejects bool metrics | Fixed (software) |
| AUD-014 | P1 | Peer observe/accept collected outside SQLite write locks; ledger uses pre-fetched observations | Fixed (software) |
| AUD-015 | P1 | Recurrent DNS peer failure: re-select observed_healthy without token; never replay verified writes | Fixed (software) |
| AUD-018 | P1 | Zyxel actionable requires collection/identity/binding; unknown AP never PoE-authorizes | Fixed (software) |
| AUD-023 | P2 | Bytecode gitignore retained; CI check in workflow | Fixed (software) |
| AUD-028 | P2 | Docs/status matrix + site migration guide updated; physical writes remain **NO-GO** | Fixed (docs) |
| AUD-026 | P2 | `worker_diagnostics.log_worker_failure` across workers; credentials sanitized | Fixed (software) |
| AUD-027 | P2 | Restart reconciliation between finalization and lifecycle | Partial — existing CAS retained; deeper interrupt matrix open |
| BUG-220/227/234/253 | P1 | Remote transport / runtime smoke / browser / Jira early-open | Fixed (software); Malachov writes + live PoE/port lab still **NO-GO** |

## 2026-12-06 — Business/logic audit follow-up

| ID | Pri | Fix | Status |
|----|-----|-----|--------|
| BUG-248 | P0 | Intentional `degraded` no longer quarantines write domain forever | Fixed |
| BUG-249 | P0 | Peer-selection can reclaim earlier unfinished peers; runtime treats degraded as verifying path | Fixed |
| BUG-250 | P1 | Continuous inspection requires known site; resolve recovered cases; `grafana='none'` | Fixed |
| BUG-251 | P1 | Malachov rejects conflicting `site_id`; intersite default fail-closed | Fixed |
| BUG-252 | P1 | Multi-WAN worker imports `wan_snapshot` (was NameError) | Fixed |
| BUG-253 | P1 | Jira early-open lost-response reconcile | Fixed (software) — GET-only `find_early_open` / `resolver_jira_open_reconcile` |
| BUG-220/227/234 | P1 | Remote transport / generated-runtime smoke / browser matrix | Fixed (software); Malachov writes remain **NO-GO** |

## 2026-12-06 — Deep prod-readiness audit follow-up (BUG-235+)

| ID | Pri | Fix | Status |
|----|-----|-----|--------|
| BUG-203 residual | P0 | Peer-selection fills `observed_healthy` ledger before `terminal_review` so finalize can complete | Fixed |
| BUG-225 residual | P0 | `resolver_forward_tick` allows read-only finalize after alert resolve when sequence is `terminal_review` | Fixed |
| BUG-235 | P0 | Shared `worker_inputs.live_payload_or_skip`; 24+ workers ignore OBSERVATIONS/EVIDENCE env unless `*_TEST_INJECT=1` | Fixed |
| BUG-236 | P0 | WAN probes require finite `observed` timestamps | Fixed |
| BUG-237 | P0 | Failback hysteresis requires explicit `True` | Fixed |
| BUG-239 | P1 | Hidden-problem detectors require finite `observed` | Fixed |
| BUG-243 | P1 | Remote-site connectivity missing/invalid ⇒ disconnected | Fixed |
| BUG-244 | P1 | Management path requires explicit `graph_complete`/`graph_fresh` | Fixed |

## 2026-12-06 — BUG-201–234 software remediation batch

Prior audits inspected selected modules only; green CI is not production readiness. Unsupported recovery and physical writes remain disabled. Physical acceptance is a separate column.

| ID | Pri | Evidence | Location | Reproduction | Fix | Regression test | Status |
|----|-----|----------|----------|--------------|-----|-----------------|--------|
| BUG-201 | P0 | Static + unit | `forward_recovery.py`, `executor_guard.py`, `production_device_adapters.py` | Physical claim then blocked settlement released quarantine | Shared quarantine predicate; blocked-with-token → uncertain; migrate conservatively | `tests/test_bug201_202_forward_quarantine.py` | Fixed (software) |
| BUG-202 | P1 | Static + unit | `forward_reconcile_abandoned` | LIMIT before skip starved new rows | Schema first; exclude reconciled before LIMIT; ASC + CAS | same + 101 reconciled slots | Fixed (software) |
| BUG-203 | P1 | Static + unit | `recovery_scenarios.py`, `forward_recovery.py`, `runtime.py` | Unreachable DNS1 blocked DNS2 | `dns-redundancy-v2` peer selection; persist order; degraded ≠ complete; v1 hash unchanged | `tests/test_bug203_234_remediation.py` | Fixed (software) |
| BUG-204 | P1 | Static | `zyxel_wifi._detect_wifi_issues` | Unknown status → outage | Enum offline vs unknown | same | Fixed (software) |
| BUG-205 | P1 | Static | `zyxel_wifi._detect_wifi_issues` | 12 clients → congestion | Density ≠ RF congestion; require util+retry | same | Fixed (software) |
| BUG-206 | P1 | Static | `zyxel_wifi_snapshot` | Stale findings actionable | Clear detections/bindings; historical_only | same | Fixed (software) |
| BUG-207 | P2 | Tracked files | `**/__pycache__` | .pyc in index | Untrack + `.gitignore` `**/__pycache__/` `*.pyc` | `git ls-files` empty for pyc | Fixed |
| BUG-208 | P0 | Integration | `continuous_inspection` | Env OBSERVATIONS as live feed | Reader/DB path; env config/test-inject only | same | Fixed (software) |
| BUG-209 | P0 | Integration | `continuous_inspection` | `incident_created` without durable case | Candidate vs commit; fingerprint dedup into resolver_cases | same | Fixed (software) |
| BUG-210 | P0 | Static | `recovery_eligibility` | Missing stop treated off | Only explicit `False` clears stop | same | Fixed (software) |
| BUG-211 | P0 | Static | `recovery_eligibility` | Acceptance from incident flag | Enrollment `physical_acceptance` only | same | Fixed (software) |
| BUG-212 | P0 | Static | `mikrotik_management_path` | Empty deps safe | Incomplete graph / unverified independent block | same | Fixed (software) |
| BUG-213 | P1 | Static | `mikrotik_poe_recovery` | Env history/cooldown | Durable attempts + group claims (advisory) | m26 + collect ledger | Fixed (software/advisory) |
| BUG-214 | P1 | Static | continuous collectors | `time.time()` restamp | Preserve observation_time; TTL | same | Fixed (software) |
| BUG-215 | P1 | Static | `continuous_inspection` | Non-durable poll budget | Schedule table next_due/attempts_hour; keep latest on skip | same | Fixed (software) |
| BUG-216 | P1 | Static | `hidden_problem_detection` | Missing DNS2 = drift | Require both fresh sides | same | Fixed (software) |
| BUG-217 | P1 | Static | `wan_failure_diagnosis` | Duplicate probes count | Unique dest+path identity | same | Fixed (software) |
| BUG-218 | P1 | Static | `wan_failure_diagnosis` | First truthy cause | Competing hypotheses / ambiguous | same | Fixed (software) |
| BUG-219 | P1 | Static | `multiwan_intelligence` | Throughput-only acceptable | Completeness + ratio bounds | same | Fixed (software) |
| BUG-220 | P1 | Integration | `remote_site_agent` | Projection only | HMAC-SHA256 observation ingest (`verify_agent_observation_mac` / `ingest_signed_observations`); writes still never replayed | `test_remote_site_transport` | Fixed (software); Malachov writes remain NO-GO |
| BUG-221 | P2 | Static | `ui/sw.js` | Deletes all caches | Owned `jarvis-shell-*` only | same | Fixed (software) |
| BUG-222 | P1 | Static | `ui/sw.js` | Caches arbitrary shell responses | Exact URL + MIME + no redirect/query/API | same | Fixed (software) |
| BUG-223 | P0 | Contract | `production_device_adapters` | Token not step/op bound | Exact logical_step→target; start-only forward | existing forward token tests + SQL bind | Fixed (software) |
| BUG-224 | P1 | Risk | `runtime.resolver_forward_tick` | Nested SQLite finalize | Explicit commit before `resolver_move` on finalize/terminal boundaries | forward terminal tests | Fixed (software); full crash-boundary matrix still advised |
| BUG-225 | P1 | Risk | forward observe/tick/terminal | Fresh verify vs resolved alert | Write vs read-only `forward_case_current`; post-op observe threshold | — | Fixed (software); delayed-scrape E2E still advised |
| BUG-226 | P0 | Verify | `reconciliation_cli` / `operator_release_forward_quarantine` | Remote quiescence flag | Existing fail-closed claim/ledger/stop checks retained; no force unlock | `test_forward_quarantine_release` | Verified / keep operator procedure |
| BUG-227 | P0 | Regression | upgrade v235 assembly | Symbol/route collisions | AST top-level def/class uniqueness + required symbol presence after staging | `test_upgrade_v235` | Fixed (software) |
| BUG-228 | P0 | Advisory gate | `incident_evidence_confidence` | Missing ts + spoofed verified | Require finite fresh ts; contradiction veto; non-dict reject | same | Fixed (software) |
| BUG-229 | P1 | Static | `mikrotik_port_recovery` | Historical CRC auto | Deltas/sustained; strict bool; return blocked_reason | same + m26 | Fixed (software) |
| BUG-230 | P1 | Cross-cut | site keys | Bare target collisions | Partial: continuous/diagnostic scopes gain site; full matrix pending | — | Partial |
| BUG-231 | P1 | Static | `root_cause_discovery` | Weak correlation promoted | Hypothesis vs probable/confirmed; config-alone needs more evidence | m25 | Fixed (software) |
| BUG-232 | P1 | Static | `diagnostic_workflow_selection` | Global latest overwrite | Per incident/generation CAS scope | — | Fixed (software) |
| BUG-233 | P1 | Static | `ai_compute_scheduler` | Truthy string readiness | Strict bool; duplicate job_id reject | m18 | Fixed (software) |
| BUG-234 | P1 | UI audit | `ui/index.html` | Browser matrix | Narrow `@media(max-width:430px)` search/nav shrink + hermetic viewport CSS contract | `test_ui_viewport_matrix` | Fixed (software); optional live Playwright soak remains |

### New / residual risks

- BUG-235/BL-PHYS: PoE/port arm + fail-closed RPC stubs packed; live CRS328 apply still lab-gated (stubs return blocked).
- BUG-224 escalate-after-terminal: software refuse escalate when resume finds completed/degraded/terminal_review; fuller crash matrix still advised.
- Malachov remote **writes** remain NO-GO; observation HMAC now requires observed+nonce anti-replay (TEST_INJECT ingest path).
- DNS peer independence: software fixed on `dns-redundancy-v2` — **bindings must rotate off v1**.
- Forward “completed” ≠ Jira `verified_repair` / causal success — intentional observational close.
- Deployment: **NO-GO** for production physical writes until fencing enrollment + lab acceptance on real CRS328.
- BUG-230: PoE/port/router health ledgers still need full site-scoped keys across multi-site.

### 2026-12-06 — Business-logic audit follow-up

| ID | Pri | Fix | Status |
|----|-----|-----|--------|
| BL-001 | P1 | PoE/port: `automatic_recover` False unless acceptance-armed; eligibility is `recovery_candidate` | Fixed |
| BL-PHYS | P1 | PoE/port acceptance file + enrollment gate + fixed CLI selectors | Fixed (software); live CRS328 lab still required |
| BUG-253 | P1 | Jira early-open GET-only reconcile before publish | Fixed (software) |
| BL-NOGO | — | Malachov write authority + empty rollback adapters + live PoE/port lab | Open (known) |
| BUG-220 | P1 | HMAC observation transport (no write replay) | Fixed (software) |
| BUG-227 | P0 | Generated runtime AST smoke uniqueness | Fixed (software) |
| BUG-234 | P1 | Viewport CSS + hermetic matrix test | Fixed (software) |

### CI

Run: `coverage run --source=resolver,upgrades,scripts -m unittest discover -s tests -p "test_*.py"; coverage report -m --fail-under=70`

Local Windows may still hit chmod/path noise; GitHub Actions is acceptance.
