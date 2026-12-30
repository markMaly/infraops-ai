# Adaptive recovery operations

Default `INFRAOPS_ADAPTIVE_RECOVERY_MODE=DISABLED`. Site overrides use `INFRAOPS_ADAPTIVE_RECOVERY_SITES`.

- `DISABLED`: existing dispatch behavior.
- `SHADOW`: compute and store decisions. Dispatch, live checks, and notifications stay unchanged.
- `ENFORCED`: holds apply only after the site is enabled, and only inside existing authorization.

Checkpoint timing uses `INFRAOPS_ADAPTIVE_CHECKPOINT_M5_SECONDS` and `INFRAOPS_ADAPTIVE_CHECKPOINT_M30_SECONDS`. Freshness uses `INFRAOPS_ADAPTIVE_FRESHNESS_SECONDS`. A future timestamp beyond the documented 5-second clock skew is rejected.

Rollback to `DISABLED` stops new enforcement. Incident history, pending claims, quarantine, cooldowns, and dependency corrections remain. Do not drop the new tables as part of rollback.

Do not change production settings from this branch. Production authorization stays false.
