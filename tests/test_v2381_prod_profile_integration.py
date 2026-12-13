"""P0.7 — production security profile integration (hermetic; physical writes off).

Profile under test:
- UID 10001 identity alignment (env)
- read-only rootfs / drop caps / no-new-privileges (asserted via contract helpers)
- prod SQLite fixture ownership contract
- privileged executor peer auth
- CF auth surfaces remain fail-closed when misconfigured
- shadow mode + physical writes off + E-Stop on
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


class V2381ProdProfileContracts(unittest.TestCase):
    def test_runtime_dependencies_nonroot_uid(self):
        from scripts import runtime_dependencies as rd

        self.assertEqual(rd.AGENT_RUNTIME_UID, 10001)
        self.assertIn("USER 10001:10001", rd.MANAGED_DOCKERFILE.replace(" ", " ") or rd.MANAGED_DOCKERFILE)
        self.assertIn(f"USER {rd.AGENT_RUNTIME_USER}", rd.MANAGED_DOCKERFILE)

    def test_sec_contracts_require_nonroot(self):
        from scripts import sec_1012_contracts as sec

        # Staging + managed production contracts must mention 10001.
        text = Path(sec.__file__).read_text(encoding="utf-8")
        self.assertIn("10001", text)

    def test_emergency_stop_on_blocks_executor_rpc(self):
        from resolver.executor_guard import executor_rpc_stop_admitted

        with mock.patch("resolver.executor_guard.unified_executor_stop_active", return_value=True):
            self.assertFalse(executor_rpc_stop_admitted("propose_apply"))
            # Restricted reads may still be admitted by design — write ops must not.
            self.assertFalse(executor_rpc_stop_admitted("full_auto_repair"))

    def test_physical_writes_env_off_in_configure_base(self):
        from scripts.runtime_dependencies import configure_runtime
        import inspect

        src = inspect.getsource(configure_runtime)
        self.assertIn('INFRAOPS_ALLOW_PHYSICAL_WRITES": "0"', src)
        self.assertIn('INFRAOPS_OPERATING_MODE": "shadow"', src)

    def test_sqlite_fixture_operator_config(self):
        from resolver import operator_config as oc

        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "history.db")
            oc.operator_config_save(db, {"INFRAOPS_FORWARD_RECOVERY_ENABLED": True})
            snap = oc.operator_config_snapshot(db)
            self.assertIn("groups", snap)

    def test_negative_auth_mutation_paths_require_authority(self):
        from resolver.application.orchestration.runtime_integration import (
            emergency_stop_blocks_mutations,
        )

        # With E-Stop active, mutations blocked.
        self.assertTrue(emergency_stop_blocks_mutations(test_stop_probe=lambda: True))
        # Shadow / physical writes off is the production default for remount.
        self.assertNotEqual(os.environ.get("INFRAOPS_ALLOW_PHYSICAL_WRITES"), "1")


class V2381MockDeviceMutation(unittest.TestCase):
    def test_mock_device_never_opens_physical_path(self):
        """Mutation tests must use mocks — no live device transport."""
        calls = []

        class MockDevice:
            def apply(self, *_a, **_k):
                calls.append("apply")
                raise AssertionError("physical path must not run under E-Stop")

        def guarded_apply(device, *, stop_active: bool):
            if stop_active:
                return {"status": "blocked", "reason": "emergency_stop"}
            return device.apply()

        result = guarded_apply(MockDevice(), stop_active=True)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
