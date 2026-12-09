import pathlib
import unittest


class StagingRuntimeGuardTests(unittest.TestCase):
    def test_agent_entrypoint_does_not_patch_safety_gates(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        text = (root / "staging" / "agent_entrypoint.py").read_text(encoding="utf-8")
        self.assertNotIn("mock.patch(", text)
        self.assertNotIn("from unittest.mock", text)
        self.assertNotIn("import unittest.mock", text)
        self.assertIn("runtime_safety_mock_detected", text)
        self.assertIn("pending_admission", text)
        self.assertIn("admitted", text)
        self.assertIn("claim_execution", text)

    def test_authority_requires_enrollment_contract(self):
        import inspect
        from resolver import recovery_authority

        source = inspect.getsource(recovery_authority.require_write_authority)
        self.assertIn("approved_operation_contract", source)
        self.assertIn("read_only_not_writable", inspect.getsource(recovery_authority))


    def test_dns_peers_require_both_protocols_and_exact_identity(self):
        from unittest.mock import patch
        from staging.agent_entrypoint import staging_dns_peers_healthy
        def observations(enrollment):
            self.assertEqual({row["address"] for row in enrollment}, {"10.89.0.53", "10.89.0.54"})
            self.assertTrue(all(row["name"] == "app.canary.staging.infraops.local." and row["expected_a"] == "10.89.0.20" for row in enrollment))
            return {row["role"]: dict(device=row["device"], address=row["address"],
                                      independent_dns_health=True, dns_transports={"udp": True, "tcp": True})
                    for row in enrollment}
        with patch("resolver.dns_live_probe.dns_live_observations", side_effect=observations):
            self.assertIs(staging_dns_peers_healthy(), True)
        for role in ("dns1", "dns2"):
            for transport in ("udp", "tcp"):
                for bad in (False, None, 1):
                    def degraded(enrollment):
                        result = observations(enrollment)
                        result[role]["dns_transports"][transport] = bad
                        return result
                    with self.subTest(role=role, transport=transport, bad=bad), patch(
                        "resolver.dns_live_probe.dns_live_observations", side_effect=degraded
                    ):
                        self.assertIs(staging_dns_peers_healthy(), False)
        with patch("resolver.dns_live_probe.dns_live_observations", side_effect=TimeoutError):
            self.assertIs(staging_dns_peers_healthy(), False)
        with patch("resolver.dns_live_probe.dns_live_observations", return_value={}):
            self.assertIs(staging_dns_peers_healthy(), False)


    def test_http_success_requires_matching_verified_evidence(self):
        from copy import deepcopy
        from staging.acceptance_scenarios import verified_http_recovery

        expected = dict(dispatch="a" * 64, generation=2, resource="service:staging-app")
        healthy_state = {
            "classification": "healthy",
            "http_status": 200,
            "healthy": True,
            "healthy_field": True,
            "probe": "staging_http_probe",
        }
        result = {
            "status": "completed", "writes": 1,
            "verification": {**expected, "source": "staging_http_probe",
                             "outcome": "passed", "observed_state": healthy_state,
                             "expected_state": "healthy"},
        }
        self.assertIs(verified_http_recovery(result, **expected), True)
        for key, values in (
            ("status", ("verification_failed", "failed", "resolved", None)),
            ("writes", (0, 2, True, 1.0, None)),
        ):
            for value in values:
                candidate = deepcopy(result)
                candidate[key] = value
                with self.subTest(key=key, value=value):
                    self.assertIs(verified_http_recovery(candidate, **expected), False)
        for key, value in (
            ("dispatch", "b" * 64), ("generation", 1), ("generation", 2.0),
            ("resource", "other"), ("source", "unknown"), ("outcome", "failed"),
            ("observed_state", {"classification": "unknown", "healthy": False}), ("expected_state", "failed"),
        ):
            candidate = deepcopy(result)
            candidate["verification"][key] = value
            with self.subTest(key=key, value=value):
                self.assertIs(verified_http_recovery(candidate, **expected), False)
        for evidence in (None, {}, [], True):
            with self.subTest(evidence=evidence):
                self.assertIs(verified_http_recovery(dict(result, verification=evidence), **expected), False)


if __name__ == "__main__":
    unittest.main()
