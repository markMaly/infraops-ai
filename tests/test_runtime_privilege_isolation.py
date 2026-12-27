"""Production privilege isolation and Unix peer authorization contracts."""
from __future__ import annotations

import os
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


class AudR302ManagedImageTests(unittest.TestCase):
    def test_managed_dockerfile_is_non_root(self):
        from scripts import runtime_dependencies as deps

        self.assertIn("USER 10001:10001", deps.MANAGED_DOCKERFILE)
        self.assertIn("USER 10001:10001", deps.LEGACY_DOCKERFILE)
        self.assertEqual(deps.AGENT_RUNTIME_UID, 10001)
        self.assertNotRegex(deps.MANAGED_DOCKERFILE, r"(?m)^USER\s+0\b")
        # Historical allowlists may still be root until prepare_agent rewrite.
        self.assertNotIn("USER 10001:10001", deps.LEGACY_DOCKERFILE_FLOATING)

    def test_scan_gate_requires_non_root_default_euid(self):
        scan = (ROOT / "scripts" / "aud_r2_02_production_image_scan.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("public_agent_default_euid_not_isolated", scan)
        self.assertNotIn("unexpected_default_uid", scan)
        self.assertIn("required_default_euid", scan)

    def test_sec_contracts_include_privilege_isolation(self):
        from scripts import sec_1012_contracts as contracts

        result = contracts.review()
        self.assertEqual(result["status"], "PASS", msg=result.get("findings"))


class AudR302PeercredTests(unittest.TestCase):
    def test_peer_uids_from_agent_database_uid(self):
        from resolver import executor_guard as guard

        with mock.patch.dict(os.environ, {"INFRAOPS_AGENT_DATABASE_UID": "10001"}, clear=True), \
                mock.patch.object(os, "geteuid", return_value=20001, create=True):
            self.assertEqual(guard.executor_rpc_peer_uids(), frozenset({10001}))

    def test_peer_authorized_allowlist(self):
        from resolver import executor_guard as guard

        class FakeConn:
            def __init__(self, uid):
                self.uid = uid

            def getsockopt(self, *_args, **_kwargs):
                import struct

                return struct.pack("3i", 1, self.uid, 10001)

        with mock.patch.dict(os.environ, {"INFRAOPS_AGENT_DATABASE_UID": "10001"}, clear=True), \
                mock.patch.object(os, "geteuid", return_value=20001, create=True):
            self.assertTrue(guard.executor_rpc_peer_authorized(FakeConn(10001)))
            self.assertFalse(guard.executor_rpc_peer_authorized(FakeConn(0)))

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux SO_PEERCRED required")
    def test_unix_peer_credentials_require_authorized_uid(self):
        from resolver import executor_guard as guard

        self.assertTrue(hasattr(socket, "SO_PEERCRED"), "Linux peer credentials unavailable")
        self.assertTrue(hasattr(os, "geteuid"), "Linux effective UID unavailable")
        uid = os.geteuid()
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        with mock.patch.dict(os.environ, {"INFRAOPS_AGENT_DATABASE_UID": str(uid)}, clear=True):
            self.assertTrue(guard.executor_rpc_peer_authorized(left))
        with mock.patch.dict(os.environ, {"INFRAOPS_AGENT_DATABASE_UID": str(uid + 1)}, clear=True):
            self.assertFalse(guard.executor_rpc_peer_authorized(left))

    def test_v237_executor_embeds_peercred(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "upgrade_v237_r302", ROOT / "upgrades" / "upgrade-infraops-v237.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        patched = mod.patch_executor("def decide(ident,action,source='manual'):\n    return {}\n")
        self.assertIn("def _infraops_executor_peer_ok(", patched)
        self.assertIn("_infraops_executor_peer_ok(conn)", patched)
        self.assertIn("peer_unauthorized", patched)


class AudR302ConfigureRuntimeTests(unittest.TestCase):
    def test_configure_runtime_source_emits_non_root_hardening(self):
        text = (ROOT / "scripts" / "runtime_dependencies.py").read_text(encoding="utf-8")
        for needle in (
            '"user": AGENT_RUNTIME_USER',
            '"cap_drop": ["ALL"]',
            '"read_only": True',
            "no-new-privileges:true",
            'INFRAOPS_AGENT_DATABASE_UID": str(AGENT_RUNTIME_UID)',
            "INFRAOPS_REQUIRE_NON_ROOT_AGENT",
            "INFRAOPS_PRIVILEGED_RECOVERY_WORKER",
            "runtime_docker_sock_forbidden",
        ):
            self.assertIn(needle, text)

    def test_docker_sock_forbidden(self):
        from scripts import runtime_dependencies as deps

        with self.assertRaisesRegex(deps.RuntimeDependencyError, "runtime_docker_sock_forbidden"):
            deps._forbid_docker_sock(
                {"volumes": [{"source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}]}
            )


class AudR302EuidRuntimeProofTests(unittest.TestCase):
    def test_verify_started_image_checks_euid(self):
        from scripts import runtime_dependencies as deps

        prepared = deps.PreparedAgent("sha256:" + "b" * 64, "img", (), "0" * 64)
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            if "inspect" in argv:
                return prepared.image_id.encode()
            if "exec" in argv:
                return b"10001\n"
            return b""

        deps.verify_started_image("cid", prepared, run=run)
        self.assertTrue(any("exec" in cmd and "geteuid" in " ".join(map(str, cmd)) for cmd in calls))

    def test_verify_started_image_rejects_root(self):
        from scripts import runtime_dependencies as deps

        prepared = deps.PreparedAgent("sha256:" + "b" * 64, "img", (), "0" * 64)

        def run(argv, **kwargs):
            if "inspect" in argv:
                return prepared.image_id.encode()
            if "exec" in argv:
                return b"0\n"
            return b""

        with self.assertRaisesRegex(deps.RuntimeDependencyError, "runtime_agent_euid_mismatch"):
            deps.verify_started_image("cid", prepared, run=run)


if __name__ == "__main__":
    unittest.main()
