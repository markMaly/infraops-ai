"""Outbound provider URL, header, model, and redirect contracts."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import traceback
import unittest
import urllib.error
from unittest.mock import Mock

from resolver.architecture import HttpProviderTransport, ProviderTransportConfig, ProviderTransportError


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
		self.opener.open.return_value = Response({"status": "completed", "output_text": "ok", "stop_reason": "end_turn", "content": [{"type": "text", "text": "ok"}], "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "ok"}]}}]})
		self.transport = HttpProviderTransport(opener=self.opener, clock=lambda: 1.0)

	def request(self):
		return self.opener.open.call_args.args[0]

	def test_openai_url_header_and_model(self):
		self.transport.openai(ProviderTransportConfig("gpt-test", api_key="openai-secret", endpoint="https://api.openai.com/v1/responses"), "prompt")
		request = self.request()
		self.assertEqual(request.full_url, "https://api.openai.com/v1/responses")
		self.assertEqual(request.headers["Authorization"], "Bearer openai-secret")
		self.assertEqual(json.loads(request.data)["model"], "gpt-test")

	def test_anthropic_and_gemini_credentials_are_isolated(self):
		self.transport.anthropic(ProviderTransportConfig("claude-test", api_key="anthropic-secret", endpoint="https://api.anthropic.com/v1/messages"), "prompt")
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

	def test_default_opener_does_not_follow_redirect_or_forward_headers(self):
		requests = []
		class Handler(BaseHTTPRequestHandler):
			def do_POST(self):
				requests.append(self.path)
				self.rfile.read(int(self.headers['Content-Length']))
				self.send_response(307)
				self.send_header('Location', f'http://127.0.0.1:{self.server.server_port}/sink')
				self.end_headers()
			def log_message(self, *_):
				pass
		server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
		thread = threading.Thread(target=server.serve_forever, daemon=True)
		thread.start()
		try:
			transport = HttpProviderTransport()
			url = f'http://127.0.0.1:{server.server_port}/start'
			with self.assertRaises(ProviderTransportError):
				transport._request('ollama', url, {'model': 'local'}, {'Authorization': 'fixture-secret'}, ProviderTransportConfig('local'))
			self.assertEqual(requests, ['/start'])
		finally:
			server.shutdown()
			server.server_close()
			thread.join(timeout=5)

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

	def test_untrusted_cloud_urls_never_dispatch(self):
		for method, endpoints in (
			('openai', ('http://api.openai.com/v1/responses', 'https://api.openai.com.evil.test/v1/responses',
				'https://api.openai.com:444/v1/responses', 'https://api.openai.com/v1/responses?key=secret',
				'https://api.openai.com@evil.test/v1/responses', 'https://127.0.0.1/v1/responses',
				'https://[::1]/v1/responses', 'https://api.anthropic.com/v1/messages')),
			('anthropic', ('https://api.anthropic.com.evil.test/v1/messages', 'https://api.openai.com/v1/responses',
				'https://api.anthropic.com/v1/messages#fragment')),
		):
			for endpoint in endpoints:
				with self.subTest(method=method, endpoint=endpoint), self.assertRaises(ValueError):
					getattr(self.transport, method)(ProviderTransportConfig('model', api_key='secret', endpoint=endpoint), 'prompt')
		self.opener.open.assert_not_called()

	def test_errors_do_not_include_provider_data_in_formatted_tracebacks(self):
		secret = 'sensitive-fixture-value'
		for failure in (
			urllib.error.HTTPError('https://example.test/?credential=' + secret, 429, secret, {'Retry-After': secret}, None),
			urllib.error.URLError(secret),
			TimeoutError(secret),
		):
			with self.subTest(failure=type(failure).__name__):
				self.opener.open.side_effect = failure
				try:
					self.transport.anthropic(ProviderTransportConfig('model', api_key=secret), 'prompt')
				except ProviderTransportError as exc:
					self.assertNotIn(secret, ''.join(traceback.format_exception(exc)))
					self.assertNotIn(secret, repr(exc.classification))
				else:
					self.fail('transport error not raised')
		self.opener.open.side_effect = None
		self.opener.open.return_value = Response({})
		self.opener.open.return_value.payload = (secret + '\\ufffd').encode() + b'\xff'
		try:
			self.transport.anthropic(ProviderTransportConfig('model', api_key=secret), 'prompt')
		except ProviderTransportError as exc:
			self.assertEqual(exc.classification['kind'], 'invalid_provider_response')
			self.assertNotIn(secret, ''.join(traceback.format_exception(exc)))
		else:
			self.fail('invalid response was accepted')

	def test_redirect_and_cloud_authority_are_rejected(self):
		with self.assertRaises(ValueError):
			self.transport.openai(ProviderTransportConfig("gpt-test", api_key="secret", endpoint="http://api.openai.test/v1/responses"), "prompt")
		with self.assertRaises(ValueError):
			self.transport.openai(ProviderTransportConfig("gpt-test", api_key="secret", endpoint="https://user:pass@api.openai.test/v1/responses"), "prompt")

	def test_local_finish_reason_has_no_default(self):
		from resolver.architecture.provider_transports import _parse_chat_completion

		message = {"content": "diagnostic advice"}
		for choice in ({"message": message}, {"finish_reason": "length", "message": message}):
			with self.subTest(choice=choice), self.assertRaises(ProviderTransportError):
				_parse_chat_completion({"choices": [choice]}, "openai_compat")
		result = _parse_chat_completion({"choices": [{"finish_reason": "stop", "message": message}]}, "openai_compat")
		self.assertEqual(result.text, "diagnostic advice")


if __name__ == "__main__":
	unittest.main()
