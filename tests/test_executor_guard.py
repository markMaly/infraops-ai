import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from resolver.executor_guard import executor_stop_active

class ExecutorGuardTests(unittest.TestCase):
    def test_stop_file_and_dangling_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"stop"
            with patch.dict(os.environ,{"INFRAOPS_EXECUTOR_STOP_FILE":str(path)}):
                self.assertFalse(executor_stop_active())
                path.touch()
                self.assertTrue(executor_stop_active())
                path.unlink()
                path.symlink_to(Path(d)/"missing")
                self.assertTrue(executor_stop_active())
    def test_inaccessible_stop_fails_closed(self):
        with patch("pathlib.Path.lstat",side_effect=PermissionError):
            self.assertTrue(executor_stop_active())
