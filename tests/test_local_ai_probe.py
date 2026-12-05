import io
import unittest
from unittest.mock import Mock
from resolver.local_ai_probe import local_ai_probe

class ProbeTests(unittest.TestCase):
    def test_available_and_missing_model(self):
        opener=Mock()
        opener.open.side_effect=lambda *a,**k: io.BytesIO(b'{"data":[{"id":"local-model"}]}')
        self.assertEqual(local_ai_probe("http://localhost:11434/v1","local-model",opener)["status"],"model_available")
        self.assertEqual(local_ai_probe("http://localhost:11434/v1","other",opener)["status"],"model_not_found")
        self.assertEqual(opener.open.call_args.args[0].full_url,"http://localhost:11434/v1/models")
    def test_no_request_for_invalid_url(self):
        opener=Mock()
        self.assertEqual(local_ai_probe("http://user:pass@localhost/v1","model",opener)["status"],"invalid_endpoint")
        opener.open.assert_not_called()
    def test_timeout(self):
        opener=Mock()
        opener.open.side_effect=TimeoutError()
        self.assertEqual(local_ai_probe("http://localhost/v1","model",opener)["status"],"unavailable")


    def test_malformed_endpoint_returns_status_without_transport(self):
        opener=Mock()
        for endpoint in ("http://[broken/v1","http://localhost:bad/v1","http://localhost:99999/v1"):
            self.assertEqual(local_ai_probe(endpoint,"model",opener),{"status":"invalid_endpoint"})
        opener.open.assert_not_called()
