import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
import resolver.routeros_compliance_read as module

class ComplianceDispatchTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file=Path(tmp.name)/"stdout"
        self.file.write_text("0\n")
        self.file.chmod(0o600)
        self.config=Mock(return_value={})
        self.identity=Mock(return_value={"identity":"core"})
        self.run=Mock(return_value={"exit_code":0,"timed_out":False,"output":{"stdout":{"path":str(self.file)}}})
        for name,value in (("routeros_cli_config",self.config),("routeros_cli_identity",self.identity),("routeros_cli_run",self.run)):
            p=patch.object(module,name,value,create=True)
            p.start()
            self.addCleanup(p.stop)
        self.q={"_ui":"routeros_compliance_read","device":"core","field":"telnet_enabled"}
    def test_fixed_read_and_projection(self):
        self.assertEqual(module.routeros_compliance_dispatch(self.q),{"status":"observed","device":"core","field":"telnet_enabled","value":False})
        self.assertIn('print count-only where name="telnet" and disabled=no',self.run.call_args.args[1])
    def test_injection_and_identity_rejected(self):
        with self.assertRaises(ValueError):
            module.routeros_compliance_dispatch(dict(self.q,field="arbitrary"))
        self.identity.return_value={"identity":'bad"'}
        with self.assertRaises(ValueError):
            module.routeros_compliance_dispatch(self.q)
        self.run.assert_not_called()
    def test_failure_and_unsafe_output(self):
        result=self.run.return_value
        self.run.return_value={"exit_code":1,"timed_out":False}
        self.assertEqual(module.routeros_compliance_dispatch(self.q),{"status":"unavailable"})
        self.run.return_value=result
        self.file.chmod(0o644)
        with self.assertRaises(ValueError):
            module.routeros_compliance_dispatch(self.q)
