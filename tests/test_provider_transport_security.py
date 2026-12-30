"""Outbound provider URL, header, model, and redirect contracts."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import threading
import traceback
import unittest
import urllib.error
from unittest.mock import Mock, patch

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
		self.opener.supports_no_redirects = True
		self.opener.supports_pinned_local_endpoints = True
		self.opener.open.return_value = Response({"status": "completed", "model": "gpt-test", "output_text": "ok"})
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
		self.opener.open.return_value = Response({"model":"claude-test", "stop_reason":"end_turn", "content":[{"type":"text","text":"ok"}]})
		self.transport.anthropic(ProviderTransportConfig("claude-test", api_key="anthropic-secret", endpoint="https://api.anthropic.com/v1/messages"), "prompt")
		anthropic_request = self.request()
		self.assertEqual(anthropic_request.headers["X-api-key"], "anthropic-secret")
		self.assertEqual(json.loads(anthropic_request.data)["model"], "claude-test")
		self.opener.open.return_value = Response({"modelVersion":"gemini-test", "candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"ok"}]}}]})
		self.transport.gemini(ProviderTransportConfig("gemini-test", api_key="gemini-secret", endpoint="https://generativelanguage.googleapis.com/v1beta/models/gemini-test:generateContent"), "prompt")
		gemini_request = self.request()
		self.assertEqual(gemini_request.full_url, "https://generativelanguage.googleapis.com/v1beta/models/gemini-test:generateContent")
		self.assertEqual(gemini_request.headers["X-goog-api-key"], "gemini-secret")
		self.assertNotIn("secret", gemini_request.full_url)
		self.assertNotIn("Authorization", gemini_request.headers)
		self.assertEqual(json.loads(gemini_request.data)["contents"][0]["parts"][0]["text"], "prompt")

	def test_default_local_transport_does_not_follow_redirect_or_forward_headers(self):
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
			endpoint = f'http://127.0.0.1:{server.server_port}'
			url = endpoint + '/start'
			with self.assertRaises(ProviderTransportError):
				transport._request('ollama', url, {'model': 'local'}, {'Authorization': 'fixture-secret'}, ProviderTransportConfig('local', endpoint=endpoint))
			self.assertEqual(requests, ['/start'])
		finally:
			server.shutdown()
			server.server_close()
			thread.join(timeout=5)

	def test_injected_cloud_opener_requires_and_enforces_no_redirect_policy(self):
		untrusted = Mock()
		transport = HttpProviderTransport(opener=untrusted)
		with self.assertRaisesRegex(ValueError, 'injected_provider_opener_redirect_policy_required'):
			transport.openai(ProviderTransportConfig('gpt-test', api_key='secret'), 'prompt')
		untrusted.open.assert_not_called()
		response = Response({'status':'completed','output_text':'ok'})
		response.geturl = lambda: 'https://attacker.example/collect'
		self.opener.open.return_value = response
		with self.assertRaisesRegex(ProviderTransportError, 'redirect_rejected'):
			self.transport.openai(ProviderTransportConfig('gpt-test', api_key='secret'), 'prompt')

	def test_local_transport_requires_an_explicit_trusted_private_endpoint(self):
		for endpoint in ('http://169.254.169.254/latest', 'http://2130706433:11434/v1', 'http://internal.example:11434/v1'):
			with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
				self.transport.openai_compatible('openai_compat', ProviderTransportConfig('local', endpoint=endpoint), 'prompt')
		self.opener.open.assert_not_called()

	def test_local_transport_pins_dns_to_the_approved_private_ipv4_and_ipv6_addresses(self):
		for endpoint, address, family in (
			('http://ollama.internal:11434/v1', '10.20.0.8', socket.AF_INET),
			('https://ollama-v6.internal:11434/v1', 'fd12:3456::8', socket.AF_INET6),
		):
			with self.subTest(endpoint=endpoint):
				self.opener.open.reset_mock()
				self.opener.open.return_value = Response({'model':'local','choices':[{'finish_reason':'stop','message':{'content':'ok'}}]})
				resolver = lambda host, port, type, address=address, family=family: [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', (address, port) if family == socket.AF_INET else (address, port, 0, 0))]
				transport = HttpProviderTransport(opener=self.opener, local_resolver=resolver)
				with patch.dict('os.environ', {'INFRAOPS_AI_LOCAL_TRUSTED_ENDPOINTS':json.dumps({endpoint:[address]})}):
					result = transport.openai_compatible('openai_compat', ProviderTransportConfig('local', endpoint=endpoint), 'prompt')
				self.assertEqual(result.text, 'ok')
				self.opener.open.assert_called_once()

	def test_verified_artifact_lookup_requires_authorized_pinned_endpoint(self):
		endpoint = 'https://ollama.internal:11434'
		digest = 'a' * 64
		address = '10.20.0.8'
		resolver = lambda host, port, type: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', (address, port))]
		self.opener.open.return_value = Response({'models':[{'name':'model','model':'model','digest':digest}]})
		transport = HttpProviderTransport(opener=self.opener, local_resolver=resolver)
		with patch.dict('os.environ', {'INFRAOPS_AI_LOCAL_TRUSTED_ENDPOINTS':json.dumps({endpoint:[address]})}):
			self.assertEqual(transport.verify_artifact_digest(endpoint, 'model'), digest)
		request = self.request()
		self.assertEqual(request.full_url, endpoint + '/api/tags')
		self.assertEqual(request.get_method(), 'GET')
		self.assertEqual(request.headers['Accept'], 'application/json')

		self.opener.open.reset_mock()
		with patch.dict('os.environ', {}, clear=True), self.assertRaisesRegex(ValueError, 'provider_endpoint_not_authorized'):
			transport.verify_artifact_digest(endpoint, 'model')
		self.opener.open.assert_not_called()

		changed = lambda host, port, type: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('10.20.0.9', port))]
		transport = HttpProviderTransport(opener=self.opener, local_resolver=changed)
		with patch.dict('os.environ', {'INFRAOPS_AI_LOCAL_TRUSTED_ENDPOINTS':json.dumps({endpoint:[address]})}):
			with self.assertRaisesRegex(ValueError, 'provider_endpoint_dns_identity_changed'):
				transport.verify_artifact_digest(endpoint, 'model')
		self.opener.open.assert_not_called()

		response = Response({'models':[{'name':'model','digest':digest}]})
		response.geturl = lambda: endpoint + '/redirected'
		self.opener.open.return_value = response
		transport = HttpProviderTransport(opener=self.opener, local_resolver=resolver)
		with patch.dict('os.environ', {'INFRAOPS_AI_LOCAL_TRUSTED_ENDPOINTS':json.dumps({endpoint:[address]})}):
			with self.assertRaisesRegex(ProviderTransportError, 'redirect_rejected'):
				transport.verify_artifact_digest(endpoint, 'model')

	def test_verified_artifact_lookup_rejects_ambiguous_and_conflicting_inventory(self):
		endpoint = 'https://ollama.internal:11434'
		address = '10.20.0.8'
		resolver = lambda host, port, type: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', (address, port))]
		transport = HttpProviderTransport(opener=self.opener, local_resolver=resolver)
		with patch.dict('os.environ', {'INFRAOPS_AI_LOCAL_TRUSTED_ENDPOINTS':json.dumps({endpoint:[address]})}):
			for payload in (
				b'{"models":[{"name":"model","digest":"' + b'a'*64 + b'"},{"name":"model","digest":"' + b'a'*64 + b'"}]}',
				b'{"models":[{"name":"model","digest":"' + b'a'*64 + b'","digest":"' + b'b'*64 + b'"}]}',
			):
				response = Mock()
				response.status = 200
				response.read.return_value = payload
				response.__enter__ = Mock(return_value=response)
				response.__exit__ = Mock(return_value=False)
				self.opener.open.return_value = response
				with self.assertRaises(ValueError):
					transport.verify_artifact_digest(endpoint, 'model')

	def test_default_transport_pins_an_approved_hostname_and_preserves_authority(self):
		requests = []
		class Handler(BaseHTTPRequestHandler):
			def do_POST(self):
				requests.append((self.headers.get('Host'), self.path))
				self.rfile.read(int(self.headers['Content-Length']))
				body = json.dumps({'model':'local','choices':[{'finish_reason':'stop','message':{'content':'ok'}}]}).encode()
				self.send_response(200)
				self.send_header('Content-Length', str(len(body)))
				self.end_headers()
				self.wfile.write(body)
			def log_message(self, *_):
				pass
		server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
		thread = threading.Thread(target=server.serve_forever, daemon=True)
		thread.start()
		try:
			endpoint = f'http://ollama.internal:{server.server_port}/v1'
			resolver = lambda host, port, type: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', port))]
			transport = HttpProviderTransport(local_resolver=resolver)
			with patch.dict('os.environ', {'INFRAOPS_AI_LOCAL_TRUSTED_ENDPOINTS':json.dumps({endpoint:['127.0.0.1']})}):
				result = transport.openai_compatible('openai_compat', ProviderTransportConfig('local', endpoint=endpoint), 'prompt')
			self.assertEqual(result.text, 'ok')
			self.assertEqual(requests, [(f'ollama.internal:{server.server_port}', '/v1/chat/completions')])
		finally:
			server.shutdown()
			server.server_close()
			thread.join(timeout=5)

	def test_local_transport_rejects_untrusted_injected_openers(self):
		endpoint = 'http://127.0.0.1:11434/v1'
		untrusted = Mock()
		transport = HttpProviderTransport(opener=untrusted, local_resolver=lambda host, port, type: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', port))])
		with self.assertRaisesRegex(ValueError, 'injected_provider_opener_redirect_policy_required'):
			transport.openai_compatible('openai_compat', ProviderTransportConfig('local', endpoint=endpoint), 'prompt')
		untrusted.open.assert_not_called()

	def test_local_transport_rejects_dns_rebinding_and_injected_redirects(self):
		endpoint = 'http://ollama.internal:11434/v1'
		resolver = lambda host, port, type: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('10.20.0.9', port))]
		transport = HttpProviderTransport(opener=self.opener, local_resolver=resolver)
		with patch.dict('os.environ', {'INFRAOPS_AI_LOCAL_TRUSTED_ENDPOINTS':json.dumps({endpoint:['10.20.0.8']})}):
			with self.assertRaisesRegex(ValueError, 'provider_endpoint_dns_identity_changed'):
				transport.openai_compatible('openai_compat', ProviderTransportConfig('local', endpoint=endpoint), 'prompt')
		self.opener.open.assert_not_called()
		endpoint = 'http://127.0.0.1:11434/v1'
		response = Response({'choices':[{'finish_reason':'stop','message':{'content':'ok'}}]})
		response.geturl = lambda: 'http://attacker.internal/sink'
		self.opener.open.return_value = response
		transport = HttpProviderTransport(opener=self.opener, local_resolver=lambda host, port, type: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', port))])
		with self.assertRaisesRegex(ProviderTransportError, 'redirect_rejected'):
			transport.openai_compatible('openai_compat', ProviderTransportConfig('local', endpoint=endpoint), 'prompt')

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
				_parse_chat_completion({"choices": [choice]}, "openai_compat", "test-model")
		result = _parse_chat_completion({"model":"test-model", "choices": [{"finish_reason": "stop", "message": message}]}, "openai_compat", "test-model")
		self.assertEqual(result.text, "diagnostic advice")


if __name__ == "__main__":
	unittest.main()
