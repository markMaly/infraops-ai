# Adaptive recovery

Adaptive recovery decides whether a repeated repair should be reused, diagnosed, held, or escalated. Historical evidence never grants write authority. Default mode is `DISABLED`. `SHADOW` records decisions without changing dispatch. `ENFORCED` applies fail-closed holds inside the existing autonomy modes.

## Identity

One builder, `adaptive_recovery_identity`, produces site, target kind, device, service, canonical action, target identity, enrollment revision, target hash, and enrollment digest. Dispatch identifiers are not stable target identity. Recording, lookup, cooldown, stability, and pre-dispatch use that builder. Legacy rows that used `service=device` and a kind/device revision are matched explicitly and reported as legacy identity. Unmapped legacy rows are not treated as a fresh success.

## Decisions

`adaptive_recovery_decide` is the single decision function. It consults emergency stop, policy, quarantine, generation, pending dispatch, failed-attempt memory, cooldown, upstream health, evidence freshness, and stable verified history. A blocked fast path cannot be bypassed by ordinary resolution while the mode is `ENFORCED`.

Failed-attempt memory has one implementation in `resolver/learning_quality.py`. Adaptive recovery delegates to it.

## Stability

A repair is not stable until the configured 5-minute and 30-minute checkpoints have elapsed and each checkpoint has its own fresh observation. Premature observations are deferred. Future timestamps, stale samples, missing samples, and reuse of one sample for two checkpoints are rejected. A confirmed relapse is not overwritten by a later healthy sample. The runtime scheduler collects observations through existing service, DNS, Docker, and application-health integrations. Unavailable monitoring stays `unknown` with the real reason.

Due checkpoints are ordered by deadline and stable checkpoint identity; disabled sites are skipped before the 50-item processing limit. This does not yet provide checkpoint claims, retry backoff, or crash-safe reconciliation. Observation identity and finalization evidence validation remain open safety issues; checkpoint projection alone must not be treated as proof of a verified recovery.

## Runtime connection

The incident worker calls the adaptive decision during diagnosis and again at pre-dispatch. Pre-dispatch reloads correlations and dependency state. The decision trace records which components participated. Mode `DISABLED` leaves legacy dispatch unchanged.

Escalation recording and verified-episode opening live in `recovery_runtime_hooks`. The worker calls those hooks and does not keep a second copy of the identity or memory write. A missing required dependency health stays unknown and cannot become a successful recovery. An absent graph does not by itself hold an ordinary repair.

Ungrouped impact propagation walks dependents of newly affected nodes. Grouped graphs keep the previous fixed-point evaluation so redundancy classification stays unchanged.

Independent verification writes one recovery record and schedules stability observation in the same episode. The record stays `UNVERIFIED` until both checkpoints succeed. Stability finalization without that record is an inconsistency: the gap is stored and learning is not reported as successful. Cooldown identity is the identity stored at scheduling, including target kind, service, fingerprint, and enrollment digest. A missing identity does not fall back to a hardcoded Ubuntu target.

Mode `DISABLED` does not start new stability sampling or dependency refresh. A site override enables only that site.

## Finding status

| Finding | Status | Evidence |
|---|---|---|
| Namespace collisions | FIXED_LOCAL | Namespace gate and safety test pass on regenerated runtime. CI on the new HEAD is still required. |
| Recovery identity mismatch | FIXED_LOCAL | `test_failed_docker_repair_blocks_after_reopen` records through the production writer, reopens the database, and checks context plus pre-dispatch. |
| Premature stability | FIXED_LOCAL | Checkpoint boundary tests reject T0+1 and accept elapsed checkpoints. |
| Placeholder stability sample | FIXED_LOCAL | Runtime due loop calls `resolver_adaptive_stability_sample`. Live container execution is not available in this environment. |
| Production container E2E | FIXED_CI_VERIFIED on `f6e4e30a` | Remount image job passed on that commit. Round 2 fixes are not yet CI-verified. |
| R2-001 recovery memory | FIXED_LOCAL | Runtime verification creates the memory record. The stability worker finalizes it only after both checkpoints. Exact-HEAD CI is still required. |
| R2-002 cooldown identity | FIXED_LOCAL | Stability rows store the original recovery identity. Cooldown lookup uses that digest. |

Production authorization remains false. Merge remains on hold until required workflows succeed on the exact HEAD.
