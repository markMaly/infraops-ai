"""Phase XXXII operating mode names (P1 rename) — aliases only, behavior unchanged.

Mode 1 → Autonomous (recovery + eligible verified rollback)
Mode 2 → Automatic (recovery without automatic rollback)
Mode 3 → Monitoring Only (observation / diagnostics; emergency fallback)
"""
from __future__ import annotations

OPERATING_MODE_ALIASES = {
    "mode1": "Autonomous",
    "mode_1": "Autonomous",
    "1": "Autonomous",
    "autonomous": "Autonomous",
    "full": "Autonomous",
    "full_auto": "Autonomous",
    "automatic_resolving_with_rollback": "Autonomous",
    "with_rollback": "Autonomous",
    "mode2": "Automatic",
    "mode_2": "Automatic",
    "2": "Automatic",
    "automatic": "Automatic",
    "automatic_resolving_without_rollback": "Automatic",
    "without_rollback": "Automatic",
    "mode3": "Monitoring Only",
    "mode_3": "Monitoring Only",
    "3": "Monitoring Only",
    "monitoring": "Monitoring Only",
    "monitoring_only": "Monitoring Only",
    "observe": "Monitoring Only",
    "shadow": "Monitoring Only",
    "shadow_mode": "Monitoring Only",
}

CANONICAL_OPERATING_MODES = (
    {
        "id": "mode1",
        "name": "Autonomous",
        "activation": "automatic_resolving_with_rollback",
        "rollback_on_failure": True,
        "mutations": True,
    },
    {
        "id": "mode2",
        "name": "Automatic",
        "activation": "automatic_resolving_without_rollback",
        "rollback_on_failure": False,
        "mutations": True,
    },
    {
        "id": "mode3",
        "name": "Monitoring Only",
        "activation": "shadow",
        "rollback_on_failure": False,
        "mutations": False,
    },
)


def operating_mode_name(mode: str | int | None) -> str | None:
    if mode is None:
        return None
    key = str(mode).strip().lower().replace(" ", "_").replace("-", "_")
    return OPERATING_MODE_ALIASES.get(key)


def resolve_operating_mode(*, mode: str | int | None = None, rollback_on_failure: bool | None = None, mutations: bool | None = None) -> dict:
    """Map legacy Mode 1/2/3 or new names to canonical operating mode.

    Unknown / None mode fails closed to Monitoring Only — never invent Autonomous.
    Explicit mutations/rollback flags still select Automatic/Autonomous.
    """
    named = operating_mode_name(mode)
    if named == "Autonomous" or (mutations is True and rollback_on_failure is True):
        row = CANONICAL_OPERATING_MODES[0]
    elif named == "Automatic" or (mutations is True and rollback_on_failure is False):
        row = CANONICAL_OPERATING_MODES[1]
    elif named == "Monitoring Only" or mutations is False:
        row = CANONICAL_OPERATING_MODES[2]
    else:
        # Fail closed: unset/unknown mode must not silently become Autonomous.
        row = CANONICAL_OPERATING_MODES[2]
    return {
        **row,
        "legacy_mode": {"Autonomous": "Mode 1", "Automatic": "Mode 2", "Monitoring Only": "Mode 3"}[row["name"]],
        "aliases": dict(OPERATING_MODE_ALIASES),
    }
