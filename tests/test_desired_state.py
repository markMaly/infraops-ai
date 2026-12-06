import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.desired_state import desired_state_rules,compliance_collect,compliance_snapshot
from resolver.routeros_compliance_read import compliance_parse_count

class DesiredStateTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.rules=[{"device":"core","expected":{"telnet_enabled":False,"ssh_enabled":True}}]
    def test_compliant_and_drift(self):
        def read(q):
            return {"status":"observed","device":q["device"],"field":q["field"],"value":True}
        compliance_collect(self.db,self.rules,read,100)
        result=compliance_snapshot(self.db,100)
        self.assertEqual({r["field"]:r["status"] for r in result["checks"]},{"telnet_enabled":"drift","ssh_enabled":"compliant"})
        self.assertEqual({r["field"]:r["security_impact"] for r in result["checks"]},{"telnet_enabled":"elevated","ssh_enabled":"limited"})
        compliance_collect(self.db,self.rules,read,101)
        self.assertEqual(len(compliance_snapshot(self.db,101)["history"]),2)
    def test_policy_change_and_stale(self):
        rpc=Mock(return_value={"status":"unavailable"})
        compliance_collect(self.db,self.rules,rpc,100)
        compliance_collect(self.db,[{"device":"core","expected":{"telnet_enabled":True}}],rpc,101)
        result=compliance_snapshot(self.db,1902)
        self.assertEqual(len(result["checks"]),1)
        self.assertEqual(result["checks"][0]["status"],"stale")
        self.assertEqual(len(result["history"]),3)
    def test_wrong_device_or_type_is_unknown(self):
        for response in ({"status":"observed","device":"other","field":"ssh_enabled","value":True},{"status":"observed","device":"core","field":"ssh_enabled","value":1}):
            compliance_collect(self.db,self.rules,Mock(return_value=response),100)
            self.assertTrue(all(x["status"]=="unknown" for x in compliance_snapshot(self.db,100)["checks"]))
    def test_invalid_rules(self):
        for rules in ([{"device":"core","expected":{"shell":True}}],self.rules*2,[{"device":"core","expected":{"ssh_enabled":1}}]):
            with self.assertRaises(ValueError):
                desired_state_rules(rules)
    def test_count_parser(self):
        self.assertFalse(compliance_parse_count(b"0\n"))
        self.assertTrue(compliance_parse_count(b"1\n"))
        for bad in (b"2",b"0\n1",b"error",b"x"*1025):
            with self.assertRaises(ValueError):
                compliance_parse_count(bad)
    def test_empty_and_disabled_enrollment(self):
        self.assertEqual(compliance_snapshot(self.db)["checks"],[])
        compliance_collect(self.db,self.rules,Mock(side_effect=TimeoutError),100)
        compliance_collect(self.db,[],Mock(),101)
        self.assertEqual(compliance_snapshot(self.db,101)["checks"],[])
