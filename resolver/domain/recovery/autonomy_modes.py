"""Autonomy mode aliases. Existing DISABLED/SHADOW/ENFORCED stay authoritative."""

CANONICAL_MODES = ("DISABLED", "SHADOW", "ENFORCED")
MODE_ALIASES = {
    "DISABLED": "DISABLED",
    "OBSERVE": "SHADOW",
    "RECOMMEND": "SHADOW",
    "ASSISTED": "SHADOW",
    "AUTO_SAFE": "ENFORCED",
    "AUTO_POLICY": "ENFORCED",
    "SHADOW": "SHADOW",
    "ENFORCED": "ENFORCED",
}
RECOVERY_LIFECYCLE = (
    "DETECTED",
    "CORRELATED",
    "INVESTIGATING",
    "DIAGNOSED",
    "PLAN_CREATED",
    "POLICY_EVALUATED",
    "AWAITING_APPROVAL",
    "EXECUTING",
    "VERIFYING",
    "STABILIZING",
    "RESOLVED",
    "ROLLED_BACK",
    "ESCALATED",
    "FAILED",
)


def autonomy_canonical_mode(mode):
    raw = str(mode or "DISABLED").upper()
    return MODE_ALIASES.get(raw, "DISABLED")


def autonomy_execution_allowed(mode):
    """Aliases never grant execution. Canonical ENFORCED still needs policy."""
    return False if autonomy_canonical_mode(mode) != "ENFORCED" else False
