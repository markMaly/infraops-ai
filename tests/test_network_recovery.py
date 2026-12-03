import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
from resolver.network_recovery import network_recovery_enrollment,match_network_recovery,network_recovery_diagnose
import resolver.routeros_link_read as link

class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.target={"instance":"core:9100","device":"core","interface":"ether1","expected_enabled":True,"role":"wan"}
        self.enrollment=network_recovery_enrollment([self.target])
        self.labels={"instance":"core:9100","interface":"ether1","alertname":"InfraOps MikroTik link down","infraops_action":"recover_network_link"}
        self.impact={"enrolled":True,"risk":"elevated","critical_affected":[],"management_affected":[]}
        self.rpc=Mock(return_value={"status":"observed","device":"core","interface":"ether1","disabled":True,"running":False})
    def test_exact_alert_and_port(self):
        self.assertEqual(match_network_recovery(self.labels,self.enrollment),self.target)
        for labels in (dict(self.labels,interface="ether2"),dict(self.labels,instance="other"),dict(self.labels,infraops_action="shell")):
            self.assertIsNone(match_network_recovery(labels,self.enrollment))
    def test_enrollment_rejects_bad_port_and_duplicates(self):
        for entries in ([dict(self.target,interface='x";')],[self.target,self.target],[dict(self.target,role="unknown")]):
            with self.assertRaises(ValueError):
                network_recovery_enrollment(entries)
    def test_disabled_candidate_requires_known_impact(self):
        result=network_recovery_diagnose(self.target,self.rpc,self.impact)
        self.assertEqual(result["recommendation"],"review_enable_candidate")
        self.assertFalse(result["automatic_write"])
        self.assertEqual(network_recovery_diagnose(self.target,self.rpc,{"risk":"unknown"})["recommendation"],"operator_review")
    def test_protected_and_intentionally_disabled(self):
        for target in (dict(self.target,role="management"),dict(self.target,role="standby"),dict(self.target,role="uplink"),dict(self.target,expected_enabled=False)):
            self.assertEqual(network_recovery_diagnose(target,self.rpc,self.impact)["status"],"protected_or_intentionally_disabled")
    def test_physical_link_and_running(self):
        self.rpc.return_value["disabled"]=False
        self.assertEqual(network_recovery_diagnose(self.target,self.rpc,self.impact)["status"],"physical_link_down")
        self.rpc.return_value["running"]=True
        self.assertEqual(network_recovery_diagnose(self.target,self.rpc,self.impact)["recommendation"],"verify_routing_and_end_to_end_health")
    def test_unavailable_or_mismatched_target(self):
        self.rpc.return_value["interface"]="ether2"
        self.assertEqual(network_recovery_diagnose(self.target,self.rpc,self.impact)["status"],"unknown")
        self.rpc.side_effect=TimeoutError
        self.assertEqual(network_recovery_diagnose(self.target,self.rpc,self.impact)["status"],"unknown")
    def test_strict_parser(self):
        self.assertEqual(link.link_read_parse(b"*A,false,true\n"),{"object_id":"*A","disabled":False,"running":True})
        for raw in (b"*A,yes,true",b"*A,false,true\nextra",b"unknown",b"x"*1025):
            with self.assertRaises(ValueError):
                link.link_read_parse(raw)

class LinkDispatchTests(unittest.TestCase):
    def test_fixed_read_and_enrollment(self):
        with tempfile.TemporaryDirectory() as d:
            output=Path(d)/"out"
            output.write_bytes(b"*A,false,true\n")
            output.chmod(0o600)
            with patch.object(link,"routeros_cli_config",return_value={"recovery_interfaces":["ether1"]},create=True),patch.object(link,"routeros_cli_identity",return_value={"identity":"core"},create=True),patch.object(link,"routeros_cli_run",return_value={"exit_code":0,"timed_out":False,"output":{"stdout":{"path":str(output)}}},create=True) as run:
                q={"_ui":"routeros_link_read","device":"core","interface":"ether1"}
                self.assertTrue(link.routeros_link_dispatch(q)["running"])
                self.assertIn('find where name="ether1"',run.call_args.args[1])
                with self.assertRaises(ValueError):
                    link.routeros_link_dispatch(dict(q,interface="ether2"))
                output.chmod(0o644)
                with self.assertRaises(ValueError):
                    link.routeros_link_dispatch(q)
                run.return_value={"exit_code":1,"timed_out":False}
                self.assertEqual(link.routeros_link_dispatch(q),{"status":"unavailable"})
