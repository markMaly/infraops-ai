"""Candidate-sandbox suite probe for deploy.prepare() unittest discovery.

Runs inside Bubblewrap during preparation. Verifies the deployment-sandbox
marker is present and that outer-host real-bwrap integration is excluded —
without attempting nested Bubblewrap (which cannot configure loopback).
"""
from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest import mock


class CandidateSandboxSuiteTests(unittest.TestCase):
    def test_deployment_sandbox_marker_is_set(self):
        from scripts import deploy as deploy_mod

        if not deploy_mod.in_deployment_sandbox():
            self.skipTest(
                "candidate-sandbox probe; exercised under deploy.prepare() discovery"
            )
        self.assertEqual(
            os.environ.get(deploy_mod.DEPLOYMENT_SANDBOX_MARKER),
            deploy_mod.DEPLOYMENT_SANDBOX_VALUE,
        )

    def test_outer_host_real_bwrap_gate_excludes_nested_execution(self):
        from scripts import deploy as deploy_mod
        import test_real_v233_v237_upgrade_chain as chain

        if not deploy_mod.in_deployment_sandbox():
            self.skipTest(
                "candidate-sandbox probe; exercised under deploy.prepare() discovery"
            )
        with self.assertRaises(unittest.SkipTest) as caught:
            chain._require_outer_host_real_bwrap()
        message = str(caught.exception)
        self.assertIn("OUTER_HOST_ONLY", message)
        self.assertIn("INFRAOPS_DEPLOYMENT_SANDBOX", message)

    def test_nested_sandbox_failure_is_not_masked_as_skip_without_marker(self):
        """Without the marker, the gate must not claim OUTER_HOST_ONLY."""
        import test_real_v233_v237_upgrade_chain as chain
        from scripts import deploy as deploy_mod

        cleared = {
            key: value
            for key, value in os.environ.items()
            if key != deploy_mod.DEPLOYMENT_SANDBOX_MARKER
        }
        with mock.patch.dict(os.environ, cleared, clear=True):
            self.assertFalse(deploy_mod.in_deployment_sandbox())
            if not Path("/usr/bin/bwrap").is_file() or not Path("/usr/bin/python3").is_file():
                with self.assertRaises(unittest.SkipTest) as caught:
                    chain._require_outer_host_real_bwrap()
                self.assertNotIn("OUTER_HOST_ONLY", str(caught.exception))
            else:
                deploy_mod2, usr_python = chain._require_outer_host_real_bwrap()
                self.assertIs(deploy_mod2, deploy_mod)
                self.assertEqual(str(usr_python), "/usr/bin/python3")


if __name__ == "__main__":
    unittest.main()
