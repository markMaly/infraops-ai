from __future__ import annotations

import unittest

from resolver.domain.episode_recurrence import (
    RECURRENCE_KEYS,
    project_recurrence_row,
)


class EpisodeRecurrenceProjectionTests(unittest.TestCase):
    def test_full_row(self):
        out = project_recurrence_row((2, 100, 200, 1, 1, 120.0))
        self.assertEqual(out["occurrences"], 2)
        self.assertEqual(out["resolved"], 1)
        self.assertEqual(out["escalated"], 1)
        self.assertEqual(out["mean_recovery_seconds"], 120.0)
        self.assertEqual(tuple(out.keys()), RECURRENCE_KEYS)

    def test_none_row(self):
        out = project_recurrence_row(None)
        self.assertEqual(out, {key: None for key in RECURRENCE_KEYS})

    def test_short_row_pads(self):
        out = project_recurrence_row((0,))
        self.assertEqual(out["occurrences"], 0)
        self.assertIsNone(out["mean_recovery_seconds"])


if __name__ == "__main__":
    unittest.main()
