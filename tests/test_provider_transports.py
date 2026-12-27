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
		self.transport = HttpProviderTransport(opener=self.opener, clock=lambda: 1.0)

	def call(self, payload, method, endpoint="https://provider.test"):
		self.opener.open.return_value = Response(payload)
		config = ProviderTransportConfig("model-x", endpoint=endpoint, api_key="key")
		if method == "openai_compatible":
			return self.transport.openai_compatible("openai_compat", config, "diagnose")
		return getattr(self.transport, method)(config, "diagnose")

	def test_openai_and_openai_compatible(self):
		result = self.call({"id": "r1", "model": "model-x", "status": "completed", "output_text": "ok", "usage": {"input_tokens": 2, "output_tokens": 3}}, "openai")
		self.assertEqual((result.text, result.input_tokens, result.output_tokens), ("ok", 2, 3))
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
		result = self.call({'status': 'completed', 'output': [{'type': 'reasoning'}, message]}, 'openai')
		self.assertEqual(result.text, 'advice')

	def test_anthropic_gemini_and_ollama(self):
		result = self.call({"id": "m1", "model": "model-x", "content": [{"type": "text", "text": "ok"}], "usage": {"input_tokens": 2, "output_tokens": 3}}, "anthropic")
		self.assertEqual(result.output_tokens, 3)
		result = self.call({"candidates": [{"content": {"parts": [{"text": "ok"}]}}], "usageMetadata": {"promptTokenCount": 2, "candidatesTokenCount": 3}}, "gemini", "https://generativelanguage.googleapis.com/v1beta/models/model-x:generateContent")
		self.assertEqual(result.text, "ok")
		result = self.call({"model": "model-x", "message": {"content": "ok"}, "prompt_eval_count": 2, "eval_count": 3}, "ollama")
		self.assertEqual(result.input_tokens, 2)

	def test_http_errors_are_classified(self):
		import urllib.error
		self.opener.open.side_effect = urllib.error.HTTPError("url", 429, "rate", {"Retry-After": "4"}, None)
		with self.assertRaises(ProviderTransportError) as raised:
			self.transport.openai(ProviderTransportConfig("model-x", api_key="key"), "prompt")
		self.assertEqual(raised.exception.classification["kind"], "rate_limited")
		self.assertTrue(raised.exception.classification["retryable"])


if __name__ == "__main__":
	unittest.main()
