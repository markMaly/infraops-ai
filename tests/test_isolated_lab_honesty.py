"""Isolated-lab honesty: remediator exit codes are not recovery, and lab PASS is not production PASS."""
from __future__ import annotations

import unittest

from lab.honesty import (
    LAB_PASS,
    assert_honest_report,
    recovery_verified,
)
from lab.runner import SCENARIO_IDS, blocked_report


class IsolatedLabHonestyTests(unittest.TestCase):
    def test_required_scenarios_are_catalogued(self):
        self.assertEqual(
            SCENARIO_IDS,
            (
                "service_unavailable",
                "container_crash",
                "dns_failure",
                "network_latency",
                "packet_loss",
                "dependency_outage",
                "monitoring_outage",
                "failed_remediation",
                "recovery_verification",
                "repeated_incident_detection",
            ),
        )

    def test_remediator_exit_code_is_not_recovery(self):
        self.assertFalse(
            recovery_verified(
                {
                    "source": "http_observe",
                    "observed_by": "independent_observer",
                    "healthy": False,
                    "used_remediator_exit_code": False,
                    "remediator_exit_code": 0,
                }
            )
        )
        self.assertFalse(
            recovery_verified(
                {
                    "source": "remediator_exit_code",
                    "observed_by": "independent_observer",
                    "healthy": True,
                    "used_remediator_exit_code": True,
                }
            )
        )
        self.assertFalse(
            recovery_verified(
                {
                    "source": "http_observe",
                    "observed_by": "remediator",
                    "healthy": True,
                    "used_remediator_exit_code": False,
                }
            )
        )
        self.assertTrue(
            recovery_verified(
                {
                    "source": "http_observe",
                    "observed_by": "independent_observer",
                    "healthy": True,
                    "used_remediator_exit_code": False,
                }
            )
        )

    def test_blocked_report_is_not_executed_and_not_production_pass(self):
        report = blocked_report("docker_cli_missing")
        self.assertEqual(report["result"], "NOT_EXECUTED")
        self.assertIs(report["executed"], False)
        self.assertIs(report["production_go"], False)
        self.assertIs(report["production_pass"], False)
        self.assertEqual(report["acceptance_scope"], "isolated_lab")
        self.assertTrue(all(row["result"] == "NOT_EXECUTED" for row in report["scenarios"]))

    def test_production_pass_label_is_rejected(self):
        report = {
            "acceptance_scope": "isolated_lab",
            "production_go": False,
            "production_pass": False,
            "result": "PASS",
            "scenarios": [],
        }
        with self.assertRaises(ValueError):
            assert_honest_report(report)

    def test_recovery_claim_without_independent_observation_is_rejected(self):
        report = {
            "acceptance_scope": "isolated_lab",
            "production_go": False,
            "production_pass": False,
            "result": LAB_PASS,
            "scenarios": [
                {
                    "id": "recovery_verification",
                    "result": LAB_PASS,
                    "recovery": {
                        "claimed": True,
                        "based_on_remediator_exit_code": True,
                        "observation": {
                            "source": "http_observe",
                            "observed_by": "independent_observer",
                            "healthy": True,
                            "used_remediator_exit_code": False,
                        },
                    },
                }
            ],
        }
        with self.assertRaises(ValueError):
            assert_honest_report(report)


class IsolatedLabDnsProtocolTests(unittest.TestCase):
    def test_dns_response_contains_expected_lab_address(self):
        import socket
        import struct

        from lab.dns_service import build_response

        qname = b"".join(bytes([len(part)]) + part.encode("ascii") for part in "app.lab.infraops.local".split(".")) + b"\x00"
        query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
        reply = build_response(query)
        self.assertGreaterEqual(len(reply), 16)
        self.assertEqual(reply[-4:], socket.inet_aton("10.90.0.20"))
