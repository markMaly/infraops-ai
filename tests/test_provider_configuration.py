"""Provider configuration and credential isolation contracts."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.architecture.ai_providers import resolve_provider_config


class ProviderConfigurationTests(unittest.TestCase):
	def test_supported_cloud_providers_have_distinct_defaults(self):
		with patch.dict(os.environ, {
			"OPENAI_API_KEY": "openai-secret",
			"ANTHROPIC_API_KEY": "anthropic-secret",
			"GEMINI_API_KEY": "gemini-secret",
		}, clear=False):
			openai = resolve_provider_config("cloud", kind="openai", model="gpt-x")
			anthropic = resolve_provider_config("cloud", kind="anthropic", model="claude-x")
			gemini = resolve_provider_config("cloud", kind="gemini", model="gemini-x")
		self.assertEqual(openai.credential, "openai-secret")
		self.assertEqual(anthropic.credential, "anthropic-secret")
		self.assertEqual(gemini.credential, "gemini-secret")
		for config in (openai, anthropic, gemini):
			self.assertNotIn(config.credential, repr(config))
		self.assertEqual(openai.model, "gpt-x")
		self.assertEqual(openai.endpoint, "https://api.openai.com/v1/responses")
		self.assertEqual(anthropic.endpoint, "https://api.anthropic.com/v1/messages")
		self.assertIn("gemini-x", gemini.endpoint)

	def test_credentials_do_not_cross_provider_boundaries(self):
		with patch.dict(os.environ, {"OPENAI_API_KEY": "openai-only", "ANTHROPIC_API_KEY": "", "GEMINI_API_KEY": ""}, clear=False):
			config = resolve_provider_config("cloud", kind="anthropic", model="claude-x", endpoint="https://api.anthropic.com/v1/messages")
		self.assertEqual(config.credential, "")
		self.assertNotEqual(config.credential, "openai-only")

	def test_secret_file_is_provider_specific(self):
		with tempfile.TemporaryDirectory() as directory:
			secret = Path(directory) / "anthropic"
			secret.write_text("anthropic-file-secret\n", encoding="utf-8")
			with patch.dict(os.environ, {"INFRAOPS_AI_CLOUD_ANTHROPIC_SECRET_FILE": str(secret), "INFRAOPS_AI_CLOUD_OPENAI_SECRET_FILE": "", "INFRAOPS_AI_CLOUD_GEMINI_SECRET_FILE": ""}, clear=True):
				anthropic = resolve_provider_config("cloud", kind="anthropic", model="claude-x")
				openai = resolve_provider_config("cloud", kind="openai", model="gpt-x")
				gemini = resolve_provider_config("cloud", kind="gemini", model="gemini-x")
		self.assertEqual(anthropic.credential, "anthropic-file-secret")
		self.assertEqual(openai.credential, "")
		self.assertEqual(gemini.credential, "")

	def test_legacy_generic_secret_file_is_rejected_for_all_cloud_providers(self):
		with patch.dict(os.environ, {"INFRAOPS_AI_CLOUD_SECRET_FILE": "legacy-file", "OPENAI_API_KEY": "explicit"}, clear=True):
			for provider in ("openai", "anthropic", "gemini"):
				with self.subTest(provider=provider), self.assertRaisesRegex(ValueError, "ambiguous_cloud_secret_file_configuration"):
					resolve_provider_config("cloud", kind=provider, model="model")

	def test_provider_and_deployment_ids_are_explicit_and_validated(self):
		with patch.dict(os.environ, {"INFRAOPS_AI_CLOUD_PROVIDER_ID": "prod-openai-eu", "INFRAOPS_AI_CLOUD_DEPLOYMENT_ID": "openai-eastus-01"}, clear=False):
			config = resolve_provider_config("cloud", kind="openai", model="gpt-x")
		self.assertEqual(config.provider_id, "prod-openai-eu")
		self.assertEqual(config.deployment_id, "openai-eastus-01")
		with patch.dict(os.environ, {"INFRAOPS_AI_CLOUD_PROVIDER_ID": "invalid id"}, clear=False):
			with self.assertRaisesRegex(ValueError, "invalid_provider_identity"):
				resolve_provider_config("cloud", kind="openai", model="gpt-x")
		with patch.dict(os.environ, {"INFRAOPS_AI_CLOUD_DEPLOYMENT_ID": "invalid id"}, clear=False):
			with self.assertRaisesRegex(ValueError, "invalid_provider_deployment_identity"):
				resolve_provider_config("cloud", kind="openai", model="gpt-x")

	def test_unknown_provider_is_rejected(self):
		with self.assertRaises(ValueError):
			resolve_provider_config("cloud", kind="not-a-provider", model="x")

	def test_disabled_providers_do_not_require_credentials(self):
		config = resolve_provider_config("cloud", kind="null", model="")
		self.assertFalse(config.transport_enabled)
		self.assertEqual(config.credential, "")


if __name__ == "__main__":
	unittest.main()
