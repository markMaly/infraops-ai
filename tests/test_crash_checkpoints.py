"""Crash checkpoint arming/hitting and non-staging fail-closed behavior."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from staging.crash_checkpoints import CHECKPOINTS, arm, hit


class CrashCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(
            os.environ,
            {"INFRAOPS_STAGING": "1", "INFRAOPS_STAGING_DATA": self.tmp.name},
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_arm_hit_consumes_once(self):
        path = arm("after_execution_claim")
        self.assertTrue(path.is_file())
        self.assertTrue(hit("after_execution_claim"))
        self.assertFalse(hit("after_execution_claim"))
        hit_file = Path(self.tmp.name) / "crash_checkpoints" / "hit-after_execution_claim"
        self.assertTrue(hit_file.is_file())

    def test_unknown_and_non_staging(self):
        with self.assertRaises(ValueError):
            arm("not_a_checkpoint")
        with patch.dict(os.environ, {"INFRAOPS_STAGING": "0"}, clear=False):
            with self.assertRaises(PermissionError):
                arm("after_finalization")
            self.assertFalse(hit("after_finalization"))

    def test_checkpoint_catalog_covers_matrix(self):
        required = {
            "after_execution_claim",
            "after_step_marker",
            "during_external_mutation",
            "before_verification",
            "after_finalization",
        }
        self.assertTrue(required.issubset(set(CHECKPOINTS)))


if __name__ == "__main__":
    unittest.main()
