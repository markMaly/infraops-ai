import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_signed_deploy import auto


class PollLockTests(unittest.TestCase):
    def test_untrusted_lock_closes_descriptor(self):
        valid = dict(st_mode=stat.S_IFREG | 0o600, st_uid=0,
                     st_nlink=1, st_dev=1, st_ino=2)
        for changes in ({"st_mode": stat.S_IFIFO | 0o600},
                        {"st_uid": 1000},
                        {"st_mode": stat.S_IFREG | 0o644},
                        {"st_nlink": 2},
                        {"st_ino": 3}):
            with self.subTest(changes=changes):
                with patch.object(auto.os, "open", return_value=42), \
                     patch.object(auto.os, "fstat", return_value=SimpleNamespace(**{**valid, **changes})), \
                     patch.object(Path, "lstat", return_value=SimpleNamespace(**valid)), \
                     patch.object(auto.os, "close") as close:
                    with self.assertRaises(ValueError):
                        auto.open_poll_lock(Path("/test/auto-deploy.lock"))
                    close.assert_called_once_with(42)

    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "target"
            target.write_text("unchanged")
            link = Path(root) / "lock"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                auto.open_poll_lock(link)
            self.assertEqual(target.read_text(), "unchanged")
