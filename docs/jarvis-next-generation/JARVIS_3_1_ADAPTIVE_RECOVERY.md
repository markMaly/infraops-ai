# JARVIS 3.1 | Adaptive recovery

**Development brief** · Branch `feature/jarvis-3-1-adaptive-recovery` · Base `9b6e2c39e7dcbf562237ea6cc31539148852c82d`

## Outcome

When a service fails again, JARVIS should explain what it tried last time, whether the repair lasted, what it checked now and why it chose a particular action. It should investigate a short-lived recovery autonomously and stop repeating a failed repair. A well-established repair should still work unattended where the operator already permits it.

Example for the incident detail, using simulated data

> **Technitium · Malachov**  
> Po poslednom reštarte sa služba obnovila na 8 minút. Rovnakú opravu som pozastavila. DNS na druhom serveri odpovedá. Na tomto serveri zlyháva aj kontrola hostiteľa. Ďalší krok je overiť dostupnosť hostiteľa.

Include only observations supported by current evidence. An unavailable probe must never be described as a failed host. Label suspected causes as hypotheses.

## Starting points on main

| Existing implementation | Development action |
|---|---|
| [MemoryIntelligenceService](../../resolver/application/use_cases/memory_intelligence.py) records incidents, RCA, feedback and remediation history | Reuse its projections for explanations. Keep a single authoritative recovery record. |
| [Learning quality](../../resolver/learning_quality.py) records contextual failures and implements a seven-day lookup | Distinguish a verified empty lookup from unavailable history. Validate the write path using a real temporary SQLite database. |
| [Runtime](../../resolver/runtime.py) calls recovery_strategy for service and Docker decisions. Alloy has a separate runbook_performance path. | Trace both shortcuts and normal resolution through dispatch. Ensure the same action cannot be retried through another route. |
| [Recovery strategy](../../resolver/recovery_strategy.py) also provides recovery_strategy_with_negatives | Reuse the contextual check. Today an absent checker or an exception can yield blocked=False. Preserve uncertainty explicitly. |
| [Troubleshooting](../../resolver/troubleshooting.py), [planner](../../resolver/application/use_cases/self_healing_planner.py) and [policy](../../resolver/application/use_cases/self_healing_policy.py) | Reuse enrolled checks, simulation and admission. Dry-run results remain simulations. |
| [Runbook learning](../../resolver/runbook_learning.py) and [forward recovery](../../resolver/forward_recovery.py) | Preserve independent verification, existing reservations, reconciliation and quarantine. Do not start a parallel repair worker. |

These observations concern source code. Verify the actual generated runtime before claiming coverage. Start with enrolled Ubuntu services, Technitium, Docker and Alloy. Exclude new device integrations, WAN policy changes, energy monitoring and release tooling.

## 1. Learn whether the repair lasted

- Trace one real code path from incident through reservation, dispatch, independent verification, escalation and recurrence. Write characterization tests before modifying decisions. Check whether failed_attempt_record opens a second writer while the outer transaction holds a write lock. Test persistence after commit, rollback and process restart. Surface recording errors without storing raw exceptions or credentials.
- Bind outcomes to site, enrolled target, action ID, enrollment revision and incident fingerprint. Keep episode ID, generation and dispatch ID for deduplication. Reuse canonical reservation identities. An operation prefix or fallback dispatch string alone cannot establish action identity. Keep legacy rows readable and exclude unbound observations from positive reuse.
- Project immediate verification and later stability separately. Suggested configurable defaults are a 30-minute observation window and a 24-hour recurrence counter. Evaluate the original verification plus independent healthy samples near 5 and 30 minutes using documented freshness tolerances. Require complete observation coverage under the existing probe policy. No data, gaps or clock anomalies yield UNKNOWN. A matching new incident after restoration within 30 minutes yields RELAPSED. Deduplicate repeated alerts for the same episode. Never count spontaneous recovery or a successful command exit as proof of repair.
- Keep immutable evidence references and timestamps. Recompute projections idempotently after restart or late events. Do not change the original verified outcome or keep a physical reservation open for 30 minutes. Use the existing migration mechanism and bounded retention. Test upgrade from a populated database.

## 2. Diagnose and recover autonomously

Implement one deterministic decision function used from package and generated runtime. Return a decision, stable reason codes, evidence references, next check, observation age and policy verdict. For the new feature use these rules in priority order.

| Condition | Behaviour |
|---|---|
| Emergency Stop, denied policy, stale generation, pending dispatch or quarantine | Preserve existing restrictions. Never issue an additional write. |
| Same action failed in the existing seven-day window or a verified repair relapsed within the observation window | Suppress automatic repetition of that action across shortcut and ordinary resolution. For relapse use a proposed 24-hour cooldown from the last distinct relapse. Repeated polls must not extend it. |
| Missing identity, unavailable memory, contradictory or incomplete evidence | Diagnose with permitted read-only checks. Never infer permission. If the action cannot be evaluated safely, hold it and report the reason. |
| Two distinct stable first-attempt outcomes for this exact context and all existing fast-path predicates true | Permit the existing shortcut to live prerequisite checks. Revalidate immediately before dispatch. |
| Other cases | Follow normal diagnosis and existing approval policy. |

For a blocked action, prefer fresh evidence already collected. Check upstream dependencies, target reachability and service health through the existing diagnostic catalog. Bound new work to three distinct read-only checks per episode within the current deadline and budgets. Persist progress across restarts. Stop on a confirmed upstream issue. If there is a different enrolled remedy, explain its expected effect, run the existing simulation where supported and subject it to all current admission checks. Never substitute arbitrary commands, change modes, increase retry limits or treat an AI score as authorization. When no safe plan remains, issue one escalation with the evidence and next step. Do not reissue it on every poll.

## 3. Explain and evaluate decisions

- Add a Slovak section **Ako sa JARVIS rozhodol** to the existing incident detail. Show similar episodes for the same target, the last action, duration of observed stability, current evidence, blocked reason and next permitted step. Distinguish proposed, simulated, executed and verified actions. Reuse the authenticated read model and site permissions. Never expose raw prompts, secrets or unrelated sites.
- Let the operator mark a recommendation useful or incorrect and give a bounded reason through the existing feedback mechanism. Deduplicate submissions. Feedback may trigger review. It cannot grant permissions or rewrite observed facts.
- Report distinct episodes, eligible decisions, confirmed stable repairs, relapses, unknown follow-ups, repeated actions suppressed, escalations and median verified recovery time. Show sample sizes and observation windows. Compare shadow decisions with the current policy on the same recorded inputs. Never claim an avoided outage based on a simulation.

## 4. Rollout and acceptance

Start disabled. Add a shadow mode that computes and displays decisions without changing dispatch, scheduling additional live checks or sending notifications. Enforce restrictions only when explicitly enabled for a site within its existing autonomy mode. A rollback must retain pending claims, cooldowns and evidence. Test all modes locally with fake adapters and a deterministic clock. No live device operations, deployment, merge or production settings changes in this task.

| Scenario | Required assertion |
|---|---|
| Two stable repairs, same enrollment, live checks pass | Existing approved path remains usable. No extra dispatch. |
| Service returns then fails after eight minutes | One relapse, no automatic repeat of the same action, bounded diagnosis and a visible reason. |
| Same target name in another site or changed enrollment | No cross-context reuse. |
| Failed repair followed by a normal resolution attempt | Same-action block survives bypass of the fast path, restart and concurrent ticks. |
| Missing checker, SQLite busy, absent table, malformed evidence or stale samples | Explicit unknown state, no learned shortcut or unverified action. |
| Duplicate alerts, late events, cooldown boundary and process restart | Deterministic counts and expiry, no duplicate work. |
| Stop activated between planning and execution | Zero new dispatches. Existing uncertain claims remain quarantined. |
| Shadow replay, operator feedback, or generated artifact | Shadow emits no writes to devices. Feedback grants no authority. Package and generated decisions agree. |

### Delivery order

1. Commit characterization tests and a short trace of the existing runtime call sites.
2. Commit durable outcome tracking, projections, migration and restart tests.
3. Commit decision logic, bounded diagnostics and runtime wiring with parity tests.
4. Commit incident UI, Slovak messages, feedback, replay report and rollback guide.

Run the existing verified incident memory reuse, memory intelligence, self-healing orchestration and generated-runtime suites, plus focused SQLite concurrency, simulated recovery and browser tests. Include commands, results, skips and remaining gaps. Demonstrate the eight-minute relapse and a successful unattended repair using the isolated lab. Provide a draft PR for review with no automatic merge. The feature is complete only when both scenarios reach the actual runtime and incident UI.
