import io
import json
import unittest
from unittest.mock import Mock,patch
from resolver.integration_http_adapters import basic_probe,token_probe,NoRedirect
from resolver.integration_ssh_adapter import ssh_probe
from resolver.integration_profiles import validate_profile,PROFILES
from resolver.integration_registry import build_connection_checks
from resolver.jira_sync import jira_probe

class Response(io.BytesIO):
    status=200

class AdapterTests(unittest.TestCase):
    def test_https_probe_pins_origin_and_filters_response(self):
        for kind,body,path in [("fibaro",[],"/api/devices"),("mikrotik",[{"name":"core"}],"/rest/system/identity")]:
            with self.subTest(kind=kind),patch("resolver.integration_http_adapters.urllib.request.build_opener") as factory:
                opener=factory.return_value
                opener.open.return_value=Response(json.dumps(body).encode())
                probe=basic_probe(kind,"https://device")
                profile={"endpoint":"https://other","username":"u","password":"p"}
                self.assertFalse(probe(profile))
                opener.open.assert_not_called()
                profile["endpoint"]="https://device"
                self.assertTrue(probe(profile))
                self.assertEqual(opener.open.call_args.args[0].full_url,"https://device"+path)
                self.assertEqual(opener.open.call_args.kwargs["timeout"],5)
    def test_token_probe_inactive_and_oversized(self):
        with patch("resolver.integration_http_adapters.urllib.request.build_opener") as factory:
            opener=factory.return_value
            probe=token_probe("cloudflare","https://api.cloudflare.com")
            profile={"endpoint":"https://api.cloudflare.com","token":"test"}
            for body,expected in [(b'{"success":true,"result":{"status":"active"}}',True),(b'{"success":true,"result":{"status":"disabled"}}',False),(b"x"*1048577,False)]:
                opener.open.return_value=Response(body)
                self.assertEqual(probe(profile),expected)
            self.assertIsNone(NoRedirect().redirect_request(None,None,302,"",{},"https://other"))
        with self.assertRaises(ValueError):
            token_probe("cloudflare","https://api.cloudflare.com.evil.example")
    def test_ssh_never_runs_commands_and_requires_known_hosts(self):
        with patch("paramiko.Ed25519Key.from_private_key") as key,patch("paramiko.SSHClient") as factory:
            client=factory.return_value
            client.get_transport.return_value.is_authenticated.return_value=True
            probe=ssh_probe("ssh://host:2222","/trusted/known_hosts")
            profile={"endpoint":"ssh://other","username":"u","private_key":"test"}
            self.assertFalse(probe(profile))
            factory.assert_not_called()
            profile["endpoint"]="ssh://host:2222"
            self.assertTrue(probe(profile))
            client.load_host_keys.assert_called_once_with("/trusted/known_hosts")
            self.assertFalse(client.connect.call_args.kwargs["allow_agent"])
            self.assertFalse(client.connect.call_args.kwargs["look_for_keys"])
            client.exec_command.assert_not_called()
            client.close.assert_called_once()
    def test_all_profile_types_reject_embedded_credentials(self):
        for kind,spec in PROFILES.items():
            credentials={k:"test" for k in spec["fields"]}
            with self.subTest(kind=kind),self.assertRaises(ValueError):
                validate_profile(kind,("ssh" if kind=="ssh" else "https")+"://u:p@host",credentials)
    def test_jira_probe_scope(self):
        probe=jira_probe("https://example.atlassian.net","OPS")
        with patch("resolver.jira_sync.JiraHistory") as client:
            self.assertFalse(probe({"endpoint":"https://other.atlassian.net","project":"OPS"}))
            client.assert_not_called()
            client.return_value._read.return_value={"key":"OPS"}
            self.assertTrue(probe({"endpoint":"https://example.atlassian.net","project":"OPS","email":"a@example.test","token":"test"}))
    def test_registry_rejects_unknown_enrollment(self):
        with self.assertRaises(ValueError):
            build_connection_checks(Mock(),[{"integration":"unknown","device":"x"}])


    def test_https_slow_body_is_rejected(self):
        with patch("resolver.integration_http_adapters.urllib.request.build_opener") as factory,patch("resolver.integration_http_adapters.time.monotonic",side_effect=[0,1,11]):
            factory.return_value.open.return_value=Response(b"[]")
            probe=basic_probe("fibaro","https://device")
            with self.assertRaises(TimeoutError):
                probe({"endpoint":"https://device","username":"u","password":"p"})

    def test_ssh_late_authentication_is_not_healthy(self):
        with patch("paramiko.Ed25519Key.from_private_key"),patch("paramiko.SSHClient") as factory,patch("resolver.integration_ssh_adapter.time.monotonic",side_effect=[0,16]):
            client=factory.return_value
            client.get_transport.return_value.is_authenticated.return_value=True
            probe=ssh_probe("ssh://host:2222","/trusted/known_hosts")
            self.assertFalse(probe({"endpoint":"ssh://host:2222","username":"u","private_key":"test"}))
            client.close.assert_called_once()

    def test_ssh_port_zero_is_rejected(self):
        with self.assertRaises(ValueError):
            ssh_probe("ssh://host:0","/trusted/known_hosts")


    def test_isolated_probe_timeout_and_secret_transport(self):
        import subprocess
        from resolver.integration_registry import isolated_integration_probe
        item={"integration":"fibaro","endpoint":"https://device"}
        profile={"endpoint":"https://device","username":"u","password":"unique-secret"}
        with patch("resolver.integration_registry.subprocess.run",side_effect=subprocess.TimeoutExpired("probe",18)) as run:
            self.assertFalse(isolated_integration_probe(item,profile))
            args=run.call_args.args[0]
            self.assertNotIn("unique-secret"," ".join(args))
            self.assertEqual(json.loads(run.call_args.kwargs["input"])["profile"],profile)
            self.assertEqual(run.call_args.kwargs["timeout"],18)

    def test_isolated_probe_real_child_rejects_mismatched_origin(self):
        from resolver.integration_registry import isolated_integration_probe
        self.assertFalse(isolated_integration_probe({"integration":"fibaro","endpoint":"https://device"},{"endpoint":"https://other","username":"u","password":"p"},timeout=5))

    def test_isolated_probe_kills_hanging_child(self):
        import time
        from resolver.integration_registry import isolated_integration_probe
        with patch("resolver.integration_registry.integration_probe_source",return_value="import time\ntime.sleep(30)\n"):
            start=time.monotonic()
            self.assertFalse(isolated_integration_probe({}, {}, timeout=0.1))
            self.assertLess(time.monotonic()-start,5)


    def test_qnap_authentication_and_logout_flow(self):
        from resolver.integration_http_adapters import qnap_probe
        from urllib.parse import parse_qs
        with patch("resolver.integration_http_adapters.urllib.request.build_opener") as factory:
            opener=factory.return_value
            probe=qnap_probe("https://nas")
            profile={"endpoint":"https://nas","username":"monitor","password":"p&+"}
            self.assertFalse(probe(dict(profile,endpoint="https://other")))
            opener.open.assert_not_called()
            opener.open.side_effect=[Response(b"<QDocRoot><authPassed>1</authPassed><authSid>abc123</authSid></QDocRoot>"),Response(b"")]
            self.assertTrue(probe(profile))
            login,logout=[call.args[0] for call in opener.open.call_args_list]
            self.assertEqual(login.full_url,"https://nas/cgi-bin/authLogin.cgi")
            self.assertEqual(login.get_method(),"POST")
            self.assertEqual(parse_qs(login.data.decode())["pwd"],["cCYr"])
            self.assertEqual(logout.full_url,"https://nas/cgi-bin/authLogout.cgi")
            self.assertEqual(parse_qs(logout.data.decode())["sid"],["abc123"])

    def test_qnap_rejects_anonymous_failed_partial_and_malformed_authentication(self):
        from resolver.integration_http_adapters import qnap_probe
        bodies=[b"<QDocRoot/>",b"<QDocRoot><authPassed>0</authPassed><authSid>abc</authSid></QDocRoot>",b"<QDocRoot><authPassed>1</authPassed><authSid>abc</authSid><need_2sv>1</need_2sv></QDocRoot>",b"<QDocRoot><authPassed>1</authPassed><authPassed>0</authPassed><authSid>abc</authSid></QDocRoot>",b"<!DOCTYPE x><QDocRoot/>",b"<broken"]
        with patch("resolver.integration_http_adapters.urllib.request.build_opener") as factory:
            probe=qnap_probe("https://nas")
            for body in bodies:
                with self.subTest(body=body):
                    opener=factory.return_value
                    opener.reset_mock()
                    opener.open.return_value=Response(body)
                    self.assertFalse(probe({"endpoint":"https://nas","username":"u","password":"p"}))
                    opener.open.assert_called_once()

    def test_qnap_isolated_child_rejects_wrong_origin(self):
        from resolver.integration_registry import isolated_integration_probe
        self.assertFalse(isolated_integration_probe({"integration":"qnap","endpoint":"https://nas"},{"endpoint":"https://other","username":"u","password":"p"},timeout=5))
