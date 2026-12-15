"""Shared projection effect overlays — incremental ≡ rebuild (EDA-018)."""
from __future__ import annotations

import time
from typing import Any, Mapping


def policy_observe_effect(event: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "kind": "policy.observe",
        "event_id": event.get("event_id"),
        "type": event.get("type"),
        "subject": event.get("subject"),
        "observed_at": event.get("observed_at") or time.time(),
        "physical_writes_requested": False,
        "authority": "none",
    }


def execution_project_effect(event: Mapping[str, Any]) -> dict[str, Any]:
    etype = str(event.get("type") or "")
    matched = etype.startswith("recovery.") or etype.startswith("execution.")
    if matched:
        return {
            "kind": "execution.project",
            "event_id": event.get("event_id"),
            "type": etype,
            "matched": True,
            "physical_writes_requested": False,
            "authority": "none",
        }
    return {
        "kind": "execution.filter",
        "event_id": event.get("event_id"),
        "type": etype,
        "matched": False,
    }
