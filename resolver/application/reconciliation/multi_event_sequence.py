"""Package twin of ``resolver_multi_event_sequence`` (FR-01 / R1).

Identical logic to the embed body in ``resolver.runtime`` (v235 raw-embeds
runtime.py). Keep both in sync — do not import this module from embed paths.
"""
from __future__ import annotations

from typing import Any


def multi_event_sequence(events: list[dict[str, Any]] | None) -> bool:
    """Validate the actual forward/compensation journal before gate settlement."""
    if not events or events[0]["step"] != -1 or events[0]["state"] != "claimed":
        return False
    verified: list[int] = []
    pending = None
    restored: list[int] = []
    rolling = False
    terminal = False
    last_state = "claimed"
    last_stamp = events[0]["observed"]
    for event in events[1:]:
        step, state = event["step"], event["state"]
        if terminal or event["observed"] < last_stamp:
            return False
        last_stamp = event["observed"]
        if state == "applying":
            if rolling or pending is not None or step != len(verified) or not 0 <= step < 4:
                return False
            pending = step
        elif state == "verifying":
            if rolling or pending != step or last_state != "applying":
                return False
        elif state == "step_verified":
            if rolling or pending != step or last_state != "verifying":
                return False
            verified.append(step)
            pending = None
        elif state == "rolling_back":
            if not rolling:
                if pending is not None:
                    if last_state != "verifying":
                        return False
                    verified.append(pending)
                    pending = None
                rolling = True
            remaining = [s for s in verified if s not in restored]
            if not remaining or step != remaining[-1] or last_state == "rolling_back":
                return False
        elif state == "step_restored":
            remaining = [s for s in verified if s not in restored]
            if not rolling or last_state != "rolling_back" or not remaining or step != remaining[-1]:
                return False
            restored.append(step)
        elif state == "verified":
            if rolling or pending is not None or not verified or step != len(verified):
                return False
            terminal = True
        elif state == "rolled_back":
            if not rolling or not verified or len(restored) != len(verified) or pending is not None:
                return False
            terminal = True
        elif state == "blocked":
            if verified or pending is not None or rolling or step != 0:
                return False
            terminal = True
        elif state in (
            "stopped",
            "precondition_changed",
            "write_uncertain",
            "verification_unknown",
            "rollback_blocked",
            "rollback_uncertain",
            "rollback_unverified",
        ):
            # Ambiguous terminals are evidence only and cannot release claims.
            if not 0 <= step < 4:
                return False
            terminal = True
        else:
            return False
        last_state = state
    return True


# Alias matching the runtime embed symbol for parity callers/tests.
resolver_multi_event_sequence = multi_event_sequence
