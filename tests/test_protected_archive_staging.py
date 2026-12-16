"""Filesystem regression tests for protected archive staging."""
import hashlib
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from protected_archive_staging import stage_archive, require_protected_directory


class ProtectedArchiveStagingTests(unittest.TestCase):
    def setUp(self):
        # /tmp is intentionally forbidden as a writable ancestor.
        self.tmp = tempfile.TemporaryDirectory(dir=Path.home())
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "source.tar.gz"
        self.data = b"release artifact"
        self.source.write_bytes(self.data)
        self.digest = hashlib.sha256(self.data).hexdigest()

    def stage(self, **overrides):
        args = dict(staging_root=self.root, expected_sha256=self.digest)
        return stage_archive(self.source, **(args | overrides))

    def test_snapshot_identity_permissions_and_cleanup(self):
        with self.stage() as snapshot:
            self.assertNotEqual(snapshot, self.source)
            self.assertEqual(snapshot.read_bytes(), self.data)
            self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o400)
            self.assertEqual(stat.S_IMODE(snapshot.parent.stat().st_mode), 0o700)
            self.source.write_bytes(b"replacement")
            self.assertEqual(snapshot.read_bytes(), self.data)
        self.assertFalse(snapshot.exists())

    def test_invalid_digest_leaves_no_snapshot(self):
        with self.assertRaises(ValueError):
            with self.stage(expected_sha256="a" * 64):
                self.fail("unverified archive exposed")
        self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_cleanup_on_consumer_failure(self):
        with self.assertRaises(RuntimeError):
            with self.stage() as snapshot:
                raise RuntimeError("consumer failure")
        self.assertFalse(snapshot.parent.exists())

    def test_insecure_root_rejected(self):
        self.root.chmod(0o755)
        try:
            with self.assertRaises(ValueError):
                require_protected_directory(self.root)
        finally:
            self.root.chmod(0o700)

    def test_symlink_source_rejected(self):
        other = self.root / "other"
        self.source.rename(other)
        self.source.symlink_to(other)
        with self.assertRaises(OSError):
            with self.stage():
                self.fail("symlink accepted")

    def test_fifo_source_rejected_without_blocking(self):
        self.source.unlink()
        os.mkfifo(self.source)
        with self.assertRaises(ValueError):
            with self.stage():
                self.fail("FIFO accepted")

    def test_symlink_staging_root_rejected(self):
        real = self.root / "real"
        real.mkdir(mode=0o700)
        alias = self.root / "alias"
        alias.symlink_to(real, target_is_directory=True)
        with self.assertRaises(ValueError):
            require_protected_directory(alias)


if __name__ == "__main__":
    unittest.main()
