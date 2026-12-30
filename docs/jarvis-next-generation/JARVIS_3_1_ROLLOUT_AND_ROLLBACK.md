# JARVIS 3.1 rollout and rollback

Default `INFRAOPS_ADAPTIVE_RECOVERY_MODE=DISABLED`. Site overrides use `INFRAOPS_ADAPTIVE_RECOVERY_SITES` JSON.

- DISABLED: existing dispatch behavior.
- SHADOW: compute and store decisions; no dispatch change, no extra live checks, no notifications.
- ENFORCED: apply holds inside existing autonomy modes after site enablement.

Rollback to DISABLED stops new enforcement. Incident history, pending claims, quarantine, cooldowns, and dependency corrections remain. Do not drop the new tables as part of rollback.

Do not change production settings as part of this branch. `production_go` stays false.
