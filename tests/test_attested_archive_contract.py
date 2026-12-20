"""Hermetic archive contract tests; no Docker daemon or production writes."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from attested_archive_contract import ARCHIVE_TAG, validate_archive


class AttestedArchiveContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "image.tar.gz"

    def make_archive(self, *, user="10001:10001",
                     cmd=None, tags=None, duplicate=False):
        config = json.dumps({"config": {
            "User": user,
            "Cmd": ["-m", "resolver.bootstrap.agent_main"] if cmd is None else cmd,
        }}).encode()
        digest = hashlib.sha256(config).hexdigest()
        name = digest + ".json"
        entry = {"Config": name, "RepoTags": [ARCHIVE_TAG] if tags is None else tags,
                 "Layers": []}
        manifest = json.dumps([entry, entry] if duplicate else [entry]).encode()
        with tarfile.open(self.path, "w:gz") as archive:
            for filename, payload in ((name, config), ("manifest.json", manifest)):
                member = tarfile.TarInfo(filename)
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
        return hashlib.sha256(self.path.read_bytes()).hexdigest(), "sha256:" + digest

    def check(self, **kwargs):
        digest, image = self.make_archive(**kwargs)
        return validate_archive(self.path, expected_sha256=digest, expected_image_id=image)

    def test_valid_contract(self):
        self.assertEqual(self.check(), (True, "archive_contract_verified"))

    def test_wrong_runtime_user(self):
        self.assertEqual(self.check(user="0"), (False, "archive_runtime_user_mismatch"))

    def test_wrong_command(self):
        self.assertEqual(self.check(cmd=["app.py"]), (False, "archive_runtime_command_mismatch"))

    def test_multiple_images(self):
        self.assertEqual(self.check(duplicate=True), (False, "archive_single_image_required"))

    def test_wrong_tag(self):
        self.assertEqual(self.check(tags=["latest"]), (False, "archive_tag_invalid"))

    def test_null_repo_tags_rejected(self):
        config = json.dumps({"config": {
            "User": "10001:10001",
            "Cmd": ["-m", "resolver.bootstrap.agent_main"],
        }}).encode()
        cfg_digest = hashlib.sha256(config).hexdigest()
        name = cfg_digest + ".json"
        entry = {"Config": name, "RepoTags": None, "Layers": []}
        manifest = json.dumps([entry]).encode()
        with tarfile.open(self.path, "w:gz") as archive:
            for filename, payload in ((name, config), ("manifest.json", manifest)):
                member = tarfile.TarInfo(filename)
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
        archive_sha = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.assertEqual(
            validate_archive(
                self.path, expected_sha256=archive_sha, expected_image_id="sha256:" + cfg_digest
            ),
            (False, "archive_tag_invalid"),
        )

    def test_wrong_digest(self):
        _, image = self.make_archive()
        self.assertEqual(validate_archive(self.path, expected_sha256="0"*64,
                         expected_image_id=image), (False, "archive_digest_mismatch"))

    def test_wrong_image(self):
        digest, _ = self.make_archive()
        self.assertEqual(validate_archive(self.path, expected_sha256=digest,
                         expected_image_id="sha256:"+"0"*64),
                         (False, "archive_image_identity_mismatch"))


if __name__ == "__main__":
    unittest.main()
