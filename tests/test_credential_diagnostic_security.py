"""Credential transport routing, authentication evidence, and destination binding."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from resolver.application.use_cases.connection_diagnostics import connection_diagnostics_run
from resolver.application.use_cases.credential_manager import credential_manager_add
from resolver.application.use_cases.credential_rotation import (
    credential_rotation_activate,
    credential_rotation_stage,
    credential_rotation_validate,
)
from resolver.application.use_cases.integration_management import integration_management_save, integration_management_test
from resolver.infrastructure.persistence.integration_management_store import IntegrationManagementStore
from resolver.infrastructure.persistence import workspace_store as _workspace_store_bind  # noqa: F401


class _Fixture(BaseHTTPRequestHandler):
    mode = "valid"
    token = "good-token"
    identity = "acct-1"
    hits = []

    def do_GET(self):
        type(self).hits.append((self.path, self.headers.get("Authorization")))
        mode = type(self).mode
        if mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "/login")
            self.end_headers()
            return
        if mode == "html":
            body = b"<html>login</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "public200":
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "public-identity":
            body = json.dumps({"accountId": type(self).identity, "displayName": "anonymous"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        auth = self.headers.get("Authorization") or ""
        if mode == "forbidden" and auth == "Bearer " + type(self).token:
            self.send_response(403)
            self.end_headers()
            return
        if auth != "Bearer " + type(self).token or mode == "invalid":
            self.send_response(401)
            self.end_headers()
            return
        if self.path.startswith("/rest/api/2/project/"):
            body = json.dumps({"key": "OPS"}).encode()
        else:
            account = "other-acct" if mode == "wrong-identity" else type(self).identity
            body = json.dumps({"accountId": account, "displayName": "operator"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        return


class CredentialDiagnosticSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "sec.db")
        self.key = Fernet.generate_key().decode("ascii")
        self._old = os.environ.get("INFRAOPS_CREDENTIAL_KEY")
        os.environ["INFRAOPS_CREDENTIAL_KEY"] = self.key
        self.addCleanup(lambda: os.environ.__setitem__("INFRAOPS_CREDENTIAL_KEY", self._old) if self._old is not None else os.environ.pop("INFRAOPS_CREDENTIAL_KEY", None))
        IntegrationManagementStore(self.db)
        _Fixture.hits = []
        _Fixture.mode = "valid"
        _Fixture.token = "good-token"
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Fixture)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=0.01), daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)
        self.endpoint = "http://127.0.0.1:%d" % self.server.server_address[1]

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _profile(self, profile_id="jira-token", **extra):
        secret = extra.pop("secret", "good-token")
        payload = {
            "id": profile_id,
            "display_name": profile_id,
            "credential_type": extra.pop("credential_type", "api_token"),
            "secret_provider": "encrypted_local",
            "allowed_integrations": extra.pop("allowed_integrations", ["jira"]),
            "environment": extra.pop("environment", "lab"),
            **extra,
        }
        return credential_manager_add(self.db, payload, actor="alice", role="admin", secret=secret, source="cli")

    def _jira(self, profile="jira-token", **extra):
        integration_management_save(
            self.db,
            {"id": extra.pop("id", "jira-1"), "integration_type": "jira", "endpoint": self.endpoint, "credential_profile": profile, "environment": "lab", "monitoring_enabled": True, **extra},
            actor="alice",
            role="admin",
            activate=True,
        )

    def test_ssh_diagnostic_makes_zero_http_requests_and_never_sends_ssh_secret(self):
        self._profile("ssh-key", credential_type="ssh_private_key", allowed_integrations=["ssh"], secret="PRIVATE-KEY-MATERIAL")
        integration_management_save(
            self.db,
            {"id": "ssh-1", "integration_type": "ssh", "endpoint": "ssh://127.0.0.1:1", "credential_profile": "ssh-key", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        with patch("resolver.application.use_cases.connection_diagnostics.urllib.request.build_opener") as opener:
            result = integration_management_test(self.db, "ssh-1")
            opener.assert_not_called()
        self.assertNotEqual(result["state"], "HEALTHY")
        self.assertEqual(result.get("http_requests"), 0)
        self.assertEqual(_Fixture.hits, [])
        self.assertNotIn("PRIVATE-KEY-MATERIAL", json.dumps(result))

    def test_enrolled_ssh_host_key_is_verified_before_authentication(self):
        import io
        import socket
        import threading
        import paramiko
        from resolver.application.use_cases.connection_diagnostics import _ssh_live_probe, ssh_enroll_host_key

        host_key = paramiko.RSAKey.generate(2048)
        client_key = paramiko.RSAKey.generate(2048)
        buf = io.StringIO()
        client_key.write_private_key(buf)
        private = buf.getvalue()

        class Server(paramiko.ServerInterface):
            def check_auth_publickey(self, username, key):
                if key.get_base64() == client_key.get_base64():
                    return paramiko.AUTH_SUCCESSFUL
                return paramiko.AUTH_FAILED

            def check_channel_request(self, kind, chanid):
                return paramiko.OPEN_SUCCEEDED

            def check_channel_exec_request(self, channel, command):
                channel.send(b"Linux\n")
                channel.send_exit_status(0)
                return True

            def get_allowed_auths(self, username):
                return "publickey"

        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(5)
        port = sock.getsockname()[1]
        stop = threading.Event()

        def serve():
            sock.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _addr = sock.accept()
                except socket.timeout:
                    continue
                def handle(conn=conn):
                    conn.settimeout(0.4)
                    try:
                        incoming = conn.recv(16, socket.MSG_PEEK)
                    except socket.timeout:
                        incoming = b""
                    except OSError:
                        conn.close()
                        return
                    if not incoming.startswith(b"SSH-"):
                        try:
                            conn.sendall(b"SSH-2.0-InfraOpsTest\r\n")
                        except OSError:
                            pass
                        conn.close()
                        return
                    conn.settimeout(None)
                    transport = paramiko.Transport(conn)
                    transport.add_server_key(host_key)
                    try:
                        transport.start_server(server=Server())
                        channel = transport.accept(3)
                        if channel is not None:
                            stop.wait(1)
                    except Exception:
                        pass
                    finally:
                        transport.close()
                threading.Thread(target=handle, daemon=True).start()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(sock.close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(stop.set)
        store = IntegrationManagementStore(self.db)
        fingerprint = host_key.get_fingerprint().hex()
        ssh_enroll_host_key(self.db, "127.0.0.1", port, fingerprint, confirm=True, actor="alice")
        profile = {"credential_type": "ssh_private_key", "username": "infraops"}
        matched = _ssh_live_probe("ssh://127.0.0.1:%s" % port, private, profile, store)
        self.assertTrue(matched["auth_ok"], matched)
        self.assertTrue(matched["capability_ok"], matched)
        self.assertEqual(matched["host_fingerprint"], fingerprint)
        store.ssh_trust_put("127.0.0.1", port, "00" * 16, "trusted")
        mismatched = _ssh_live_probe("ssh://127.0.0.1:%s" % port, private, profile, store)
        self.assertFalse(mismatched["auth_ok"])
        self.assertFalse(mismatched["capability_ok"])
        self.assertNotEqual(mismatched.get("host_fingerprint"), "00" * 16)

    def test_incompatible_ssh_credential_rejected_before_secret_retrieval(self):
        self._profile("api-token", credential_type="api_token", allowed_integrations=["ssh"])
        integration_management_save(
            self.db,
            {"id": "ssh-2", "integration_type": "ssh", "endpoint": "ssh://dns1", "credential_profile": "api-token", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        with patch("resolver.application.use_cases.connection_diagnostics.credential_manager_resolve_secret") as resolve:
            result = integration_management_test(self.db, "ssh-2")
            resolve.assert_not_called()
        self.assertEqual(result["state"], "CONFIGURATION_INVALID")
        self.assertEqual(result.get("http_requests"), 0)

    def test_unsupported_integration_cannot_report_healthy(self):
        result = connection_diagnostics_run(self.db, {"id": "smtp-1", "integration_type": "smtp", "endpoint": "smtp://mail", "enabled": True})
        self.assertNotEqual(result["state"], "HEALTHY")
        self.assertEqual(result["state"], "CONFIGURATION_INVALID")

    def test_public_http_200_is_not_authentication(self):
        self._profile()
        self._jira()
        _Fixture.mode = "public200"
        result = integration_management_test(self.db, "jira-1")
        self.assertEqual(result["state"], "AUTHENTICATION_FAILED")
        self.assertFalse(result.get("authentication_evidence"))

    def test_authenticated_jira_identity_is_required_for_healthy(self):
        self._profile()
        self._jira()
        result = integration_management_test(self.db, "jira-1")
        self.assertEqual(result["state"], "HEALTHY")
        self.assertEqual(result.get("authenticated_identity"), "acct-1")
        self.assertTrue(any(path == "/rest/api/2/myself" for path, _auth in _Fixture.hits))

    def test_redirect_html_401_403_wrong_identity_and_unavailable(self):
        self._profile()
        self._jira()
        cases = {
            "redirect": "AUTHENTICATION_FAILED",
            "html": "AUTHENTICATION_FAILED",
            "invalid": "AUTHENTICATION_FAILED",
            "forbidden": "AUTHORIZATION_FAILED",
        }
        for mode in cases:
            _Fixture.mode = mode
            result = integration_management_test(self.db, "jira-1")
            self.assertNotEqual(result["state"], "HEALTHY", mode)
        integration_management_save(
            self.db,
            {"id": "jira-1", "integration_type": "jira", "endpoint": self.endpoint, "credential_profile": "jira-token", "environment": "lab", "monitoring_enabled": True, "expected_identity": "acct-1"},
            actor="alice",
            role="admin",
            activate=True,
        )
        _Fixture.mode = "wrong-identity"
        wrong = integration_management_test(self.db, "jira-1")
        self.assertEqual(wrong["state"], "AUTHORIZATION_FAILED")
        self.server.shutdown()
        down = integration_management_test(self.db, "jira-1")
        self.assertEqual(down["state"], "DISCONNECTED")

    def test_rotation_rejects_public_200_and_preserves_active_secret(self):
        self._profile("rot")
        self._jira("rot", id="jira-rot")
        _Fixture.mode = "public200"
        staged = credential_rotation_stage(self.db, "rot", "good-token", actor="alice", role="admin")
        validated = credential_rotation_validate(self.db, "rot", staged["version"])
        self.assertFalse(validated["validated"])
        activated = credential_rotation_activate(self.db, "rot", staged["version"], actor="alice", role="admin")
        self.assertFalse(activated["activated"])
        self.assertEqual(IntegrationManagementStore(self.db).get_profile("rot")["version"], 1)

    def test_endpoint_change_invalidates_prior_validation_evidence(self):
        self._profile("rot")
        self._jira("rot", id="jira-rot")
        staged = credential_rotation_stage(self.db, "rot", "good-token", actor="alice", role="admin")
        self.assertTrue(credential_rotation_validate(self.db, "rot", staged["version"])["validated"])
        before = IntegrationManagementStore(self.db).get_integration("jira-rot")["config_version"]
        integration_management_save(
            self.db,
            {"id": "jira-rot", "integration_type": "jira", "endpoint": self.endpoint + "/", "credential_profile": "rot", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        after = IntegrationManagementStore(self.db).get_integration("jira-rot")["config_version"]
        self.assertGreater(after, before)
        evidence = IntegrationManagementStore(self.db).list_rotation_evidence("rot", staged["version"])
        self.assertTrue(evidence)
        self.assertNotEqual(int(evidence[0]["config_revision"]), int(after))

    def test_expired_credential_is_not_activated_by_diagnostics(self):
        self._profile("expired", expires_at=1)
        self._jira("expired", id="jira-expired")
        result = connection_diagnostics_run(
            self.db,
            IntegrationManagementStore(self.db).get_integration("jira-expired"),
            now=10,
        )
        self.assertEqual(result["state"], "CREDENTIAL_EXPIRED")
        self.assertEqual(_Fixture.hits, [])

    def test_public_identity_without_credential_is_not_authentication(self):
        self._profile()
        self._jira()
        _Fixture.mode = "public-identity"
        result = integration_management_test(self.db, "jira-1")
        self.assertEqual(result["state"], "AUTHENTICATION_FAILED")
        self.assertFalse(result.get("authentication_evidence"))

    def test_site_and_target_mismatch_reject_before_secret_retrieval(self):
        self._profile("scoped", site="lab", allowed_targets=["other-host"])
        integration_management_save(
            self.db,
            {"id": "jira-scope", "integration_type": "jira", "endpoint": self.endpoint, "credential_profile": "scoped", "environment": "lab", "site": "other", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        with patch("resolver.application.use_cases.connection_diagnostics.credential_manager_resolve_secret") as resolve:
            mismatched = integration_management_test(self.db, "jira-scope")
            resolve.assert_not_called()
        self.assertEqual(mismatched["state"], "CONFIGURATION_INVALID")
        self.assertEqual(_Fixture.hits, [])

    def test_destination_userinfo_is_rejected_before_secret_retrieval(self):
        self._profile()
        integration_management_save(
            self.db,
            {"id": "jira-userinfo", "integration_type": "jira", "endpoint": "https://token@example.invalid", "credential_profile": "jira-token", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        with patch("resolver.application.use_cases.connection_diagnostics.credential_manager_resolve_secret") as resolve:
            result = integration_management_test(self.db, "jira-userinfo")
            resolve.assert_not_called()
        self.assertEqual(result["state"], "CONFIGURATION_INVALID")

    def test_invalid_tls_certificate_fails_closed(self):
        import ssl
        import subprocess
        cert = Path(self.tmp.name) / "cert.pem"
        key = Path(self.tmp.name) / "key.pem"
        subprocess.check_call([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key), "-out", str(cert),
            "-days", "1", "-nodes", "-subj", "/CN=localhost",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        tls = ThreadingHTTPServer(("127.0.0.1", 0), _Fixture)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        tls.socket = context.wrap_socket(tls.socket, server_side=True)
        thread = threading.Thread(target=lambda: tls.serve_forever(poll_interval=0.01), daemon=True)
        thread.start()
        self.addCleanup(lambda: (tls.shutdown(), tls.server_close(), thread.join(timeout=2)))
        self._profile("tls")
        integration_management_save(
            self.db,
            {"id": "jira-tls", "integration_type": "jira", "endpoint": "https://127.0.0.1:%d" % tls.server_address[1], "credential_profile": "tls", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        result = integration_management_test(self.db, "jira-tls")
        self.assertEqual(result["state"], "CERTIFICATE_INVALID")

    def test_unsupported_authentication_cannot_report_healthy(self):
        self._profile("webhookish", credential_type="webhook_secret", allowed_integrations=["jira"])
        integration_management_save(
            self.db,
            {"id": "jira-webhook", "integration_type": "jira", "endpoint": self.endpoint, "credential_profile": "webhookish", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        result = integration_management_test(self.db, "jira-webhook")
        self.assertNotEqual(result["state"], "HEALTHY")
        self.assertEqual(result["state"], "CONFIGURATION_INVALID")

    def test_generated_runtime_ssh_diagnostic_makes_zero_http_requests(self):
        import importlib.util
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("upgrade_v238_diag", root / "upgrades" / "upgrade-infraops-v238.py")
        upgrade = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(upgrade)
        block = upgrade._intelligent_infrastructure_modules()
        self.assertIn("def connection_diagnostics_run", block)
        ns = {}
        for name in (
            "rbac",
            "event_timeline",
            "domain/contracts/events",
            "domain/contracts/observation_clock",
            "domain/dependencies/model",
            "domain/dependencies/evaluation",
        ):
            exec(upgrade._load(name), ns)
        exec(block, ns)
        self._profile("ssh-key", credential_type="ssh_private_key", allowed_integrations=["ssh"], secret="PRIVATE-KEY-MATERIAL")
        integration_management_save(
            self.db,
            {"id": "ssh-flat", "integration_type": "ssh", "endpoint": "ssh://127.0.0.1:1", "credential_profile": "ssh-key", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        record = IntegrationManagementStore(self.db).get_integration("ssh-flat")
        result = ns["connection_diagnostics_run"](self.db, record)
        self.assertEqual(result.get("http_requests"), 0)
        self.assertNotEqual(result["state"], "HEALTHY")
        self.assertNotIn("PRIVATE-KEY-MATERIAL", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
