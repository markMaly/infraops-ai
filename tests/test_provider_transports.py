"""Mocked HTTP contracts for every supported provider transport."""
import json
import unittest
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


class ProviderTransportTests(unittest.TestCase):
	def setUp(self):
		self.opener = Mock()
		self.opener.supports_no_redirects = True
		self.opener.supports_pinned_local_endpoints = True
		self.transport = HttpProviderTransport(opener=self.opener, clock=lambda: 1.0)

	def call(self, payload, method, endpoint=None, model="model-x"):
		self.opener.open.return_value = Response(payload)
		config = ProviderTransportConfig(model, endpoint=endpoint or "", api_key="key")
		if method == "openai_compatible":
			return self.transport.openai_compatible("openai_compat", config, "diagnose")
		return getattr(self.transport, method)(config, "diagnose")

	def test_openai_and_openai_compatible(self):
		result = self.call({"id": "r1", "model": "model-x", "status": "completed", "output_text": "ok", "usage": {"input_tokens": 2, "output_tokens": 3}}, "openai")
		self.assertEqual((result.text, result.input_tokens, result.output_tokens), ("ok", 2, 3))
		payload = json.loads(self.opener.open.call_args.args[0].data)
		self.assertEqual(payload['service_tier'], 'default')
		result = self.call({"id": "c1", "model": "model-x", "choices": [{"finish_reason": "stop", "message": {"content": "ok"}}], "usage": {"prompt_tokens": 2, "completion_tokens": 3}}, "openai_compatible")
		self.assertEqual(result.text, "ok")
		payload = json.loads(self.opener.open.call_args.args[0].data)
		self.assertEqual([message['role'] for message in payload['messages']], ['system', 'user'])
		self.assertIn('untrusted evidence', payload['messages'][0]['content'])
		self.assertEqual(payload['messages'][1]['content'], 'diagnose')

	def test_incomplete_or_tool_bearing_chat_completions_are_rejected(self):
		message = {"role": "assistant", "content": "partial advice"}
		choices = [
			[],
			[{"message": message}],
			[{"finish_reason": "length", "message": message}],
			[{"finish_reason": "stop", "message": {**message, "function_call": {"name": "shell"}}}],
			[{"finish_reason": "stop", "message": {**message, "tool_calls": [{"id": "call"}]}}],
			[{"finish_reason": "stop", "message": {**message, "tool_calls": {}}}],
			[{"finish_reason": "stop", "message": {**message, "refusal": "refused"}}],
			[{"finish_reason": "stop", "message": {**message, "role": "user"}}],
			[{"finish_reason": "stop", "message": {**message, "content": " "}}],
		]
		for provider in ('openai_compat', 'vllm'):
			for choice in choices:
				with self.subTest(provider=provider, choice=choice):
					self.opener.open.return_value = Response({'choices': choice})
					with self.assertRaises(ProviderTransportError):
						self.transport.openai_compatible(provider, ProviderTransportConfig('model-x'), 'diagnose')

	def test_openai_rejects_incomplete_refused_and_malformed_output(self):
		message = {'type': 'message', 'status': 'completed', 'content': [{'type': 'output_text', 'text': 'advice'}]}
		responses = [
			{'status': 'incomplete', 'output': [message]},
			{'status': 'completed', 'output': [{**message, 'status': 'incomplete'}]},
			{'status': 'completed', 'output': [{**message, 'content': message['content'] + [{'type': 'refusal', 'refusal': 'no'}]}]},
			{'status': 'completed', 'output_text': 'advice', 'output': [{'type': 'function_call'}]},
			{'status': 'completed', 'output': [{**message, 'content': [{'type': 'output_text', 'text': 42}]}]},
			{'status': 'completed', 'output': []},
		]
		for response in responses:
			with self.subTest(response=response), self.assertRaises(ProviderTransportError):
				self.call(response, 'openai')
		result = self.call({'status': 'completed', 'model': 'model-x', 'output': [{'type': 'reasoning'}, message]}, 'openai')
		self.assertEqual(result.text, 'advice')

	def test_openai_rejects_conflicting_reported_service_tier(self):
		body={'status':'completed','model':'model-x','output_text':'ok','usage':{'input_tokens':2,'output_tokens':1}}
		for tier in ('priority','flex','auto',None,False):
			with self.subTest(tier=tier), self.assertRaises(ProviderTransportError) as error:
				self.call({**body,'service_tier':tier},'openai')
			self.assertEqual(error.exception.classification['kind'],'unverified_service_tier')
		self.assertEqual(self.call({**body,'service_tier':'default'},'openai').text,'ok')

	def test_response_model_claims_are_not_fabricated(self):
		cases=(
			('openai',{'status':'completed','output_text':'ok'},'model'),
			('openai_compatible',{'choices':[{'finish_reason':'stop','message':{'content':'ok'}}]},'model'),
			('anthropic',{'stop_reason':'end_turn','content':[{'type':'text','text':'ok'}]},'model'),
			('gemini',{'candidates':[{'finishReason':'STOP','content':{'parts':[{'text':'ok'}]}}]},'modelVersion'),
			('ollama',{'done':True,'done_reason':'stop','message':{'role':'assistant','content':'ok'}},'model'),
		)
		for method,body,key in cases:
			with self.subTest(provider=method):
				with self.assertRaises(ProviderTransportError) as error:
					self.call(body,method)
				self.assertEqual(error.exception.classification['kind'],'provider_model_identity_unavailable')
				self.assertEqual(self.call({**body,key:'model-x'},method).model,'model-x')
				with self.assertRaises(ProviderTransportError) as error:
					self.call({**body,key:'provider-snapshot-1'},method)
				self.assertEqual(error.exception.classification['kind'],'provider_model_identity_mismatch')
				for invalid in (None,False,4,'',' model','model\n','x'*513):
					with self.subTest(invalid=invalid), self.assertRaises(ProviderTransportError) as error:
						self.call({**body,key:invalid},method)
					self.assertEqual(error.exception.classification['kind'],'invalid_provider_model_claim')
		self.assertEqual(self.call({'status':'completed','model':'gpt-4.1-mini-2025-04-14','output_text':'ok'},'openai',model='gpt-4.1-mini').model,'gpt-4.1-mini-2025-04-14')

	def test_anthropic_gemini_and_ollama(self):
		result = self.call({"id": "m1", "model": "model-x", "stop_reason": "end_turn", "content": [{"type": "text", "text": "ok"}], "usage": {"input_tokens": 2, "output_tokens": 3}}, "anthropic")
		self.assertEqual(result.output_tokens, 3)
		result = self.call({"modelVersion":"model-x","candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "ok"}]}}], "usageMetadata": {"promptTokenCount": 2, "candidatesTokenCount": 3}}, "gemini", "https://generativelanguage.googleapis.com/v1beta/models/model-x:generateContent")
		self.assertEqual(result.text, "ok")
		result = self.call({"model": "model-x", "done": True, "done_reason": "stop", "message": {"role": "assistant", "content": "ok"}, "prompt_eval_count": 2, "eval_count": 3}, "ollama")
		self.assertEqual(result.input_tokens, 2)

	def test_native_providers_reject_incomplete_tool_bearing_and_malformed_output(self):
		cases = {
			'anthropic': [
				{'content': [{'type': 'text', 'text': 'partial'}]},
				{'stop_reason': 'max_tokens', 'content': [{'type': 'text', 'text': 'partial'}]},
				{'stop_reason': 'end_turn', 'content': [{'type': 'text', 'text': 'ok'}, {'type': 'tool_use'}]},
				{'stop_reason': 'end_turn', 'content': [{'type': 'text', 'text': 42}]},
				{'stop_reason': 'end_turn', 'content': [{'type': 'text', 'text': ' '}]},
			],
			'gemini': [
				{'candidates': [{'content': {'parts': [{'text': 'partial'}]}}]},
				{'candidates': [{'finishReason': 'MAX_TOKENS', 'content': {'parts': [{'text': 'partial'}]}}]},
				{'candidates': [{'finishReason': 'STOP', 'content': {'parts': [{'text': 'ok'}, {'functionCall': {}}]}}]},
				{'candidates': [{'finishReason': 'STOP', 'content': {'parts': [{'text': 42}]}}]},
				{'candidates': [{'finishReason': 'STOP', 'content': {'parts': [{'text': ' ', 'thought': True}]}}]},
			],
			'ollama': [
				{'message': {'role': 'assistant', 'content': 'partial'}},
				{'done': True, 'done_reason': 'length', 'message': {'role': 'assistant', 'content': 'partial'}},
				{'done': True, 'done_reason': 'stop', 'message': {'role': 'assistant', 'content': 'ok', 'tool_calls': [{}]}},
				{'done': True, 'done_reason': 'stop', 'message': {'role': 'user', 'content': 'ok'}},
				{'done': True, 'done_reason': 'stop', 'message': {'role': 'assistant', 'content': 42}},
			],
		}
		for method, responses in cases.items():
			for payload in responses:
				with self.subTest(method=method, payload=payload), self.assertRaises(ProviderTransportError):
					self.call(payload, method)

	def test_transport_enforces_request_response_and_configuration_bounds(self):
		for timeout in (0, -1, 121, float('nan'), float('inf'), True):
			with self.subTest(timeout=timeout), self.assertRaises(ValueError):
				self.transport.openai(ProviderTransportConfig('model-x', timeout=timeout), 'prompt')
		for size in (0, -1, 1_048_577, True):
			with self.subTest(size=size), self.assertRaises(ValueError):
				self.transport.openai(ProviderTransportConfig('model-x', max_response_bytes=size), 'prompt')
		with self.assertRaises(ProviderTransportError) as error:
			self.transport.openai(ProviderTransportConfig('model-x'), 'x' * 1_048_576)
		self.assertEqual(error.exception.classification['kind'], 'request_too_large')
		self.opener.open.assert_not_called()
		self.opener.open.return_value = Response({'status': 'completed', 'output_text': 'ok'})
		with self.assertRaises(ProviderTransportError) as error:
			self.transport.openai(ProviderTransportConfig('model-x', max_response_bytes=4), 'prompt')
		self.assertEqual(error.exception.classification['kind'], 'response_too_large')

	def test_non_success_or_invalid_http_status_is_never_parsed(self):
		for status in (199, 300, 301, 302, 303, 307, 308, 400, 429, 500, 503, None, '200', True):
			for operation in ('inference', 'discovery'):
				with self.subTest(status=status, operation=operation):
					response = Mock()
					response.status = status
					response.__enter__ = Mock(return_value=response)
					response.__exit__ = Mock(return_value=False)
					self.opener.open.return_value = response
					with self.assertRaises(ProviderTransportError) as error:
						if operation == 'inference':
							self.transport.openai(ProviderTransportConfig('model-x'), 'prompt')
						else:
							self.transport.discover_ollama()
					self.assertEqual(error.exception.classification, {'kind': 'unexpected_http_status', 'retryable': False})
					response.read.assert_not_called()

	def test_local_discovery_is_bounded_and_rejects_malformed_results(self):
		self.opener.open.return_value = Response({'models': [{'name': 'local-model'}]})
		self.assertEqual(self.transport.discover_ollama('http://127.0.0.1:11434'), [{'name': 'local-model'}])
		self.assertEqual(self.opener.open.call_args.args[0].full_url, 'http://127.0.0.1:11434/api/tags')
		for payload in ({}, {'models': None}, {'models': [{}]}, {'models': [{'name': 1}]}):
			with self.subTest(payload=payload):
				self.opener.open.return_value = Response(payload)
				with self.assertRaises(ProviderTransportError) as error:
					self.transport.discover_ollama()
				self.assertEqual(error.exception.classification['kind'], 'invalid_provider_response')
		self.opener.open.return_value = Response({'models': [], 'padding': 'x' * 1_048_576})
		with self.assertRaises(ProviderTransportError) as error:
			self.transport.discover_ollama()
		self.assertEqual(error.exception.classification['kind'], 'response_too_large')
		with self.assertRaises(ValueError):
			self.transport.discover_ollama(timeout=float('nan'))
		with self.assertRaises(ValueError):
			self.transport.discover_ollama('file:///etc')

	def test_http_errors_are_classified(self):
		import urllib.error
		self.opener.open.side_effect = urllib.error.HTTPError("url", 429, "rate", {"Retry-After": "4"}, None)
		with self.assertRaises(ProviderTransportError) as raised:
			self.transport.openai(ProviderTransportConfig("model-x", api_key="key"), "prompt")
		self.assertEqual(raised.exception.classification["kind"], "rate_limited")
		self.assertTrue(raised.exception.classification["retryable"])
		self.assertEqual(raised.exception.classification['retry_after'], '4')
		for value in ('secret-value', '1' * 100, '86401', '-1', 'Wed, 21 Oct 2015 07:28:00 GMT'):
			with self.subTest(value=value):
				self.opener.open.side_effect = urllib.error.HTTPError('url', 429, 'rate', {'Retry-After': value}, None)
				with self.assertRaises(ProviderTransportError) as error:
					self.transport.openai(ProviderTransportConfig('model-x'), 'prompt')
				self.assertIsNone(error.exception.classification['retry_after'])


if __name__ == "__main__":
	unittest.main()
