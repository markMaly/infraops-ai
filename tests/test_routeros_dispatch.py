import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch,Mock
import resolver.routeros_topology_read as module

class DispatchTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file=Path(tmp.name)/"output"
        self.file.write_text("0 address=192.168.7.1 mac-address=AA:BB:CC:DD:EE:FF secret=private")
        self.file.chmod(0o600)
        self.config=Mock(return_value={"name":"enrolled"})
        self.identity=Mock(return_value={"identity":"core"})
        self.run=Mock(return_value={"exit_code":0,"timed_out":False,"output":{"stdout":{"path":str(self.file)}}})
        for name,value in (("routeros_cli_config",self.config),("routeros_cli_identity",self.identity),("routeros_cli_run",self.run)):
            p=patch.object(module,name,value,create=True)
            p.start()
            self.addCleanup(p.stop)
        self.request={"_ui":"routeros_topology_read","device":"core","kind":"arp"}
    def test_read_only_projection(self):
        result=module.routeros_topology_dispatch(self.request)
        self.assertEqual(result["status"],"observed")
        self.assertEqual(result["rows"],[{"address":"192.168.7.1","mac-address":"AA:BB:CC:DD:EE:FF"}])
        self.assertIn("/ip/arp/print terse without-paging",self.run.call_args.args[1])
    def test_no_arbitrary_path_or_identity_injection(self):
        for bad in (dict(self.request,kind="shell"),dict(self.request,command="arbitrary")):
            with self.assertRaises(ValueError):
                module.routeros_topology_dispatch(bad)
        self.identity.return_value={"identity":'bad"'}
        with self.assertRaises(ValueError):
            module.routeros_topology_dispatch(self.request)
        self.run.assert_not_called()
    def test_timeout_and_exit_code(self):
        for status in ({"exit_code":1,"timed_out":False},{"exit_code":0,"timed_out":True}):
            self.run.return_value=status
            self.assertEqual(module.routeros_topology_dispatch(self.request),{"status":"unavailable"})
    def test_reject_unsafe_file_permissions_and_symlink(self):
        self.file.chmod(0o644)
        with self.assertRaises(ValueError):
            module.routeros_topology_dispatch(self.request)
        self.file.chmod(0o600)
        link=self.file.with_name("link")
        link.symlink_to(self.file)
        self.run.return_value["output"]["stdout"]["path"]=str(link)
        with self.assertRaises(OSError):
            module.routeros_topology_dispatch(self.request)
    def test_parser_limits(self):
        self.assertEqual(module.topology_parse("arp","0 address=999.0.0.1 mac-address=AA:BB:CC:DD:EE:FF"),[])
        self.assertEqual(len(module.topology_parse("fdb","0 on-interface=ether1 mac-address=AA:BB:CC:DD:EE:FF")),1)
        with self.assertRaises(ValueError):
            module.topology_parse("arp",("\n".join(f"{i} address=192.168.7.1 mac-address=AA:BB:CC:DD:EE:FF" for i in range(501))))
