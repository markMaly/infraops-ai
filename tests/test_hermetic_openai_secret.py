"""FIX-121/125 — hermetic openai secret fixture contract."""
from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest import mock

from hermetic_openai_secret import (
    DIR_MODE,
    SECRET_MODE,
    SECRET_PATH,
    _secret_ok,
    ensure_hermetic_openai_secret,
)


class HermeticOpenaiSecretTests(unittest.TestCase):
    def test_secret_ok_rejects_world_readable(self):
        with mock.patch.object(Path, "is_file", return_value=True), mock.patch.object(
            Path, "stat"
        ) as st, mock.patch("os.access", return_value=True), mock.patch.object(
            Path, "read_text", return_value="ci-fixture\n"
        ):
            st.return_value = mock.Mock(st_uid=os.getuid(), st_mode=0o100644)
            self.assertFalse(_secret_ok(SECRET_PATH))

    def test_secret_ok_requires_owner_and_0600(self):
        with mock.patch.object(Path, "is_file", return_value=True), mock.patch.object(
            Path, "stat"
        ) as st, mock.patch("os.access", return_value=True), mock.patch.object(
            Path, "read_text", return_value="ci-fixture\n"
        ):
            st.return_value = mock.Mock(st_uid=os.getuid(), st_mode=0o100600)
            self.assertTrue(_secret_ok(SECRET_PATH))

    def test_modes_are_restrictive(self):
        self.assertEqual(SECRET_MODE, 0o600)
        self.assertEqual(DIR_MODE, 0o755)
        self.assertEqual(SECRET_MODE & 0o077, 0)

    def test_ensure_is_idempotent_when_ok(self):
        with mock.patch("hermetic_openai_secret._secret_ok", return_value=True):
            self.assertEqual(ensure_hermetic_openai_secret(), SECRET_PATH)


if __name__ == "__main__":
    unittest.main()
