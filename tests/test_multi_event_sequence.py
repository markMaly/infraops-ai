from __future__ import annotations

import re
import unittest
from pathlib import Path

from resolver.application.reconciliation.multi_event_sequence import (
    multi_event_sequence,
    resolver_multi_event_sequence,
)

ROOT = Path(__file__).resolve().parents[1]


def _evt(step: int, state: str, observed: float) -> dict:
    return {"step": step, "state": state, "observed": observed}


def _load_runtime_twin():
    """Exec only the embed twin from runtime.py (module is not package-importable)."""
    source = (ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8")
    start = source.index("\ndef resolver_multi_event_sequence(events):")
    end = source.index("\ndef resolver_record_multi_audit(", start)
    block = source[start + 1 : end]
    # Drop the leading docstring so tabs/quotes in comments cannot break exec.
    block = re.sub(r'^def resolver_multi_event_sequence\(events\):\n\t"""[\s\S]*?"""\n', 
                   "def resolver_multi_event_sequence(events):\n", block, count=1)
    ns: dict = {}
    exec(compile(block, "runtime.py", "exec"), ns, ns)
    return ns["resolver_multi_event_sequence"]


class MultiEventSequenceTests(unittest.TestCase):
    def test_verified_happy_path(self):
        events = [
            _evt(-1, "claimed", 1),
            _evt(0, "applying", 2),
            _evt(0, "verifying", 3),
            _evt(0, "step_verified", 4),
            _evt(1, "verified", 5),
        ]
        self.assertTrue(multi_event_sequence(events))

    def test_rollback_path(self):
        events = [
            _evt(-1, "claimed", 1),
            _evt(0, "applying", 2),
            _evt(0, "verifying", 3),
            _evt(0, "rolling_back", 4),
            _evt(0, "step_restored", 5),
            _evt(0, "rolled_back", 6),
        ]
        self.assertTrue(multi_event_sequence(events))

    def test_blocked_early(self):
        events = [_evt(-1, "claimed", 1), _evt(0, "blocked", 2)]
        self.assertTrue(multi_event_sequence(events))

    def test_ambiguous_terminal(self):
        events = [
            _evt(-1, "claimed", 1),
            _evt(0, "applying", 2),
            _evt(0, "write_uncertain", 3),
        ]
        self.assertTrue(multi_event_sequence(events))

    def test_negatives(self):
        self.assertFalse(multi_event_sequence(None))
        self.assertFalse(multi_event_sequence([]))
        self.assertFalse(multi_event_sequence([_evt(0, "claimed", 1)]))
        self.assertFalse(
            multi_event_sequence(
                [_evt(-1, "claimed", 2), _evt(0, "applying", 1)]  # out of order stamps
            )
        )

    def test_alias_and_runtime_twin_parity(self):
        runtime_fn = _load_runtime_twin()
        cases = [
            [
                _evt(-1, "claimed", 1),
                _evt(0, "applying", 2),
                _evt(0, "verifying", 3),
                _evt(0, "step_verified", 4),
                _evt(1, "verified", 5),
            ],
            [_evt(-1, "claimed", 1), _evt(0, "blocked", 2)],
            [_evt(-1, "claimed", 1), _evt(0, "applying", 2), _evt(0, "verified", 3)],
            None,
            [],
        ]
        self.assertIs(resolver_multi_event_sequence, multi_event_sequence)
        for events in cases:
            self.assertEqual(multi_event_sequence(events), runtime_fn(events))


if __name__ == "__main__":
    unittest.main()
