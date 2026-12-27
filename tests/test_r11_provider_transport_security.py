"""Round 11 outbound provider URL, header, model, and redirect contracts."""
import json
import unittest
from unittest.mock import Mock

from resolver.architecture import HttpProviderTransport, ProviderTransportConfig


class Response:
	status = 200
	headers = {}

	def __init__(self, payload):
		self.payload = json.dumps(payload).encode()

	def __enter__(self):
		return self

	def __exit__(self, *_):
		return False

	def read(self, _):
		return self.payload


class ProviderTransportSecurityTests(unittest.TestCase):
	def setUp(self):
		self.opener = Mock()
		self.opener.open.return_value = Response({"output_text": "ok", "content": [{"type": "text", "text": "ok"}], "candidates": [{"content": {"parts": [{"text": "ok"}]}}]})
		self.transport = HttpProviderTransport(opener=self.opener, clock=lambda: 1.0)

	def request(self):
		return self.opener.open.call_args.args[0]

	def test_openai_url_header_and_model(self):
		self.transport.openai(ProviderTransportConfig("gpt-test", api_key="openai-secret", endpoint="https://api.openai.test/v1/responses"), "prompt")
		request = self.request()
		self.assertEqual(request.full_url, "https://api.openai.test/v1/responses")
		self.assertEqual(request.headers["Authorization"], "Bearer openai-secret")
		self.assertEqual(json.loads(request.data)["model"], "gpt-test")

	def test_anthropic_and_gemini_credentials_are_isolated(self):
		self.transport.anthropic(ProviderTransportConfig("claude-test", api_key="anthropic-secret", endpoint="https://api.anthropic.test/v1/messages"), "prompt")
		anthropic_request = self.request()
		self.assertEqual(anthropic_request.headers["X-api-key"], "anthropic-secret")
		self.assertEqual(json.loads(anthropic_request.data)["model"], "claude-test")
		self.transport.gemini(ProviderTransportConfig("gemini-test", api_key="gemini-secret", endpoint="https://generativelanguage.googleapis.com/v1beta/models/gemini-test:generateContent"), "prompt")
		gemini_request = self.request()
		self.assertEqual(gemini_request.full_url, "https://generativelanguage.googleapis.com/v1beta/models/gemini-test:generateContent")
		self.assertEqual(gemini_request.headers["X-goog-api-key"], "gemini-secret")
		self.assertNotIn("secret", gemini_request.full_url)
		self.assertNotIn("Authorization", gemini_request.headers)
		self.assertEqual(json.loads(gemini_request.data)["contents"][0]["parts"][0]["text"], "prompt")

	def test_gemini_rejects_mismatched_model_and_untrusted_authority_before_dispatch(self):
		for endpoint in (
			"https://generativelanguage.googleapis.com/v1beta/models/other:generateContent",
			"https://generativelanguage.googleapis.com.evil.test/v1beta/models/gemini-test:generateContent",
			"https://generativelanguage.googleapis.com/v1beta/models/gemini-test:generateContent?key=secret",
		):
			with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
				self.transport.gemini(ProviderTransportConfig("gemini-test", api_key="gemini-secret", endpoint=endpoint), "prompt")
		self.opener.open.assert_not_called()
		with self.assertRaises(ValueError):
			self.transport.gemini(ProviderTransportConfig("../other", api_key="gemini-secret"), "prompt")
		self.opener.open.assert_not_called()
		self.assertNotIn("gemini-secret", repr(ProviderTransportConfig("gemini-test", api_key="gemini-secret")))

	def test_redirect_and_cloud_authority_are_rejected(self):
		with self.assertRaises(ValueError):
			self.transport.openai(ProviderTransportConfig("gpt-test", api_key="secret", endpoint="http://api.openai.test/v1/responses"), "prompt")
		with self.assertRaises(ValueError):
			self.transport.openai(ProviderTransportConfig("gpt-test", api_key="secret", endpoint="https://user:pass@api.openai.test/v1/responses"), "prompt")


if __name__ == "__main__":
	unittest.main()
