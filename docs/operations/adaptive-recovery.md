# Adaptive recovery operations

Default `INFRAOPS_ADAPTIVE_RECOVERY_MODE=DISABLED`. Site overrides use `INFRAOPS_ADAPTIVE_RECOVERY_SITES`, a JSON object mapping site identifiers to modes. Site identifiers match case-insensitively and must be at most 64 characters. Malformed configuration, invalid entries, and duplicate identifiers with conflicting modes raise a configuration error rather than falling back to the global mode.

- `DISABLED`: existing dispatch behavior.
- `SHADOW`: compute and store decisions. Dispatch, live checks, and notifications stay unchanged.
- `ENFORCED`: holds apply only after the site is enabled, and only inside existing authorization.

Checkpoint timing uses `INFRAOPS_ADAPTIVE_CHECKPOINT_M5_SECONDS` and `INFRAOPS_ADAPTIVE_CHECKPOINT_M30_SECONDS`. Freshness uses `INFRAOPS_ADAPTIVE_FRESHNESS_SECONDS`. A future timestamp beyond the documented 5-second clock skew is rejected.

Rollback to `DISABLED` stops new enforcement. Incident history, pending claims, quarantine, cooldowns, and dependency corrections remain. Do not drop the new tables as part of rollback.

Successful independent verification creates the recovery memory record before stability observation. `VERIFIED_SUCCESS` is written only after the configured stability checkpoints. When enforced recovery is held, diagnostics record host, storage, memory, dependency, application, Docker, and network observations. Missing Docker or network monitors stay unknown.

Operator feedback requires an authenticated administrator and a site. Feedback can change a later decision. It does not grant execution, clear Emergency Stop, or rewrite observations.

Do not change production settings from this branch. Production authorization stays false.
