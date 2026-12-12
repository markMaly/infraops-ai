import hashlib
import unittest
from unittest.mock import Mock, patch
from resolver.endpoint_live_probe import validate_target, direct_probe, observe


class EndpointLiveProbeTests(unittest.TestCase):
    def setUp(self):
        self.target=dict(endpoint="lab",address="192.168.7.25",port=443,
                         protocol="https",path="/health",
                         expected_sha256=hashlib.sha256(b"healthy").hexdigest())

    def test_denies_non_lan_and_hostname(self):
        for address in ("127.0.0.1","169.254.169.254","8.8.8.8","localhost","::1"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                validate_target(dict(self.target,address=address))

    def test_rejects_bad_path_and_port(self):
        for change in (dict(path="//other"),dict(path="/../secret"),
                       dict(path="/health?x=1"),dict(port=True),dict(port=0)):
            with self.subTest(change=change),self.assertRaises(ValueError):
                validate_target(dict(self.target,**change))

    @patch("resolver.endpoint_live_probe.http.client.HTTPSConnection")
    def test_https_canary(self, connection):
        client=connection.return_value
        response=client.getresponse.return_value
        response.status=200
        response.getheader.return_value="identity"
        response.read.return_value=b"healthy"
        self.assertTrue(direct_probe(self.target))
        self.assertTrue(connection.call_args.kwargs["context"].check_hostname)
        client.close.assert_called_once()
        response.read.return_value=b"wrong content"
        self.assertFalse(direct_probe(self.target))

    @patch("resolver.endpoint_live_probe.http.client.HTTPSConnection")
    def test_no_redirect_follow(self, connection):
        response=connection.return_value.getresponse.return_value
        response.status=302
        self.assertFalse(direct_probe(self.target))
        connection.assert_called_once()
        response.read.assert_not_called()

    def test_tcp_not_application_health(self):
        target=dict(self.target,protocol="tcp",path=None,expected_sha256=None)
        result=observe(target,probe=lambda _:True,clock=lambda:100)
        self.assertTrue(result["success"])
        self.assertIsNone(result["application_canary"])
        self.assertFalse(result["write_authorized"])

    def test_timeout_unverified(self):
        result=observe(self.target,probe=Mock(side_effect=TimeoutError),clock=lambda:100)
        self.assertIsNone(result["success"])
        self.assertIsNone(result["application_canary"])
