"""Package twin of ``_resolver_settings_from_row`` (FR-01 / R1).

Fail-closed merge of resolver settings JSON onto defaults. Missing or
non-boolean ``emergency_stop`` engages stop; invalid ``auto_mode`` falls back
to ``safe``. Hermetic/unit only — the embed twin remains in ``runtime.py``.
"""
from __future__ import annotations

import json
from typing import Any


def merge_resolver_settings(
    row: Any,
    defaults: dict[str, Any],
) -> dict[str, Any]:
    """Merge sqlite settings row onto defaults without silently clearing stop.

    ``row`` is a sqlite ``fetchone`` tuple whose first column is JSON text, or
    ``None`` when no row exists. ``defaults`` must include at least
    ``emergency_stop`` and ``auto_mode``.
    """
    raw: dict[str, Any] = {}
    if row:
        try:
            parsed = json.loads(row[0])
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            raw = parsed
    settings = {**defaults, **raw}
    if type(raw.get("emergency_stop")) is not bool:
        settings["emergency_stop"] = True
    if type(raw.get("auto_mode")) is not str or raw.get("auto_mode") not in ("safe", "full"):
        # Invalid auto_mode must not unlock full autonomy.
        if "auto_mode" not in raw:
            settings["auto_mode"] = defaults["auto_mode"]
        else:
            settings["auto_mode"] = "safe"
    return settings


# Alias matching the embed twin name for parity callers.
_resolver_settings_from_row = merge_resolver_settings
