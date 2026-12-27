"""Claim test environment restores deployment settings after use."""
from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from tests.helpers.claim_environment import hermetic_claim_env, install_hermetic_claim_env


class ClaimEnvironmentTests(unittest.TestCase):
	def test_context_restores_settings_even_after_exception(self):
		with patch.dict(os.environ, {"INFRAOPS_DEPLOYMENT": "production"}, clear=True):
			with self.assertRaisesRegex(RuntimeError, "fixture failure"):
				with hermetic_claim_env():
					self.assertEqual(os.environ["INFRAOPS_DEPLOYMENT"], "test")
					os.environ["INFRAOPS_STAGING"] = "changed"
					raise RuntimeError("fixture failure")
			self.assertEqual(os.environ["INFRAOPS_DEPLOYMENT"], "production")
			self.assertNotIn("INFRAOPS_STAGING", os.environ)

	def test_test_cleanup_restores_existing_and_absent_settings(self):
		with patch.dict(os.environ, {"INFRAOPS_STAGING": "original"}, clear=True):
			case = unittest.TestCase()
			install_hermetic_claim_env(case)
			self.assertEqual(os.environ["INFRAOPS_DEPLOYMENT"], "test")
			os.environ["INFRAOPS_STAGING"] = "changed"
			case.doCleanups()
			self.assertNotIn("INFRAOPS_DEPLOYMENT", os.environ)
			self.assertEqual(os.environ["INFRAOPS_STAGING"], "original")


if __name__ == "__main__":
	unittest.main()
