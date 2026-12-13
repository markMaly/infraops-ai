import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.wan_controller_helper import apply,observe,enable

class WanControllerHelperTests(unittest.TestCase):
    def setUp(self):
        self.c={}
        self.before=("*A",True,5,b"script\n")
        self.after=("*A",False,6,b"script\n")
        self.writer=Mock(return_value=True)
        self.checker=Mock(side_effect=["primary_failed_backup_healthy_client_failed","primary_failed_backup_healthy_client_failed","client_healthy_backup_active"])
    def execute(self,reader,stop=lambda:False,acceptance=lambda _:True):
        return apply(self.c,reader,self.checker,self.writer,stop,lambda:self.c,lambda _:None,acceptance)
    def test_verified_recovery(self):
        self.assertTrue(self.execute(Mock(side_effect=[self.before,self.before,self.after])))
        self.writer.assert_called_once_with(self.c,self.before)
    def test_changed_state_denied(self):
        self.assertFalse(self.execute(Mock(side_effect=[self.before,("*B",True,5,b"script\n")])))
        self.writer.assert_not_called()
    def test_stop_denies_write(self):
        self.assertFalse(self.execute(Mock(),lambda:True))
        self.writer.assert_not_called()
    def test_enabled_scheduler_never_written(self):
        self.assertFalse(self.execute(Mock(return_value=self.after)))
        self.writer.assert_not_called()
    def test_unknown_health_blocks(self):
        self.checker=Mock(return_value="unknown")
        self.assertFalse(self.execute(Mock(return_value=self.before)))
        self.writer.assert_not_called()
    def test_revision_changed_after_write(self):
        self.assertFalse(self.execute(Mock(side_effect=[self.before,self.before,("*A",False,6,b"other\n")])))
        self.writer.assert_called_once()

    def test_missing_or_expired_acceptance_blocks_before_read(self):
        reader=Mock()
        self.assertFalse(self.execute(reader,acceptance=lambda _:False))
        reader.assert_not_called()
        self.writer.assert_not_called()
    def test_revoked_acceptance_blocks_at_write_boundary(self):
        self.assertFalse(self.execute(Mock(return_value=self.before),acceptance=Mock(side_effect=[True,False])))
        self.writer.assert_not_called()
    def test_management_or_backup_health_changes_before_write(self):
        self.checker=Mock(side_effect=["primary_failed_backup_healthy_client_failed","blocked"])
        self.assertFalse(self.execute(Mock(return_value=self.before)))
        self.writer.assert_not_called()


    def test_reload_change_denies_write(self):
        reader=Mock(return_value=self.before)
        self.assertFalse(apply(self.c,reader,self.checker,self.writer,lambda:False,Mock(side_effect=[self.c,{"changed":True}]),lambda _:None,lambda _:True))
        self.writer.assert_not_called()

    def test_unverified_execution_and_stop_during_verification(self):
        self.writer.return_value=False
        self.assertFalse(self.execute(Mock(return_value=self.before)))
        self.writer.return_value=True
        self.checker=Mock(return_value="primary_failed_backup_healthy_client_failed")
        self.assertFalse(self.execute(Mock(side_effect=[self.before,self.before,self.after,self.after,self.after])))
        self.checker=Mock(return_value="primary_failed_backup_healthy_client_failed")
        self.assertFalse(self.execute(Mock(return_value=self.before),stop=Mock(side_effect=[False,False,False,False,True])))

class WanBoundaryTests(unittest.TestCase):
    def setUp(self):
        import hashlib
        self.source=b':put "test"\n'
        self.c={"enabled":True,"accepted":True,"management_independent":True,"alias":"core","identity":"CCR-Core","scheduler":"wan","script":"controller","script_sha256":hashlib.sha256(self.source).hexdigest(),"policy":"read,write,test","interval":"00:00:30","probe":"/opt/infraops/health","probe_sha256":"a"*64}
    def test_validate_contract_rejects_untrusted_fields(self):
        from resolver.wan_controller_helper import validate
        self.assertEqual(validate(self.c),self.c)
        for changes in ({"enabled":1},{"accepted":False},{"management_independent":False},{"alias":"bad name"},{"identity":'bad"identity'},{"scheduler":"x;command"},{"script_sha256":"bad"},{"policy":"read;write"},{"interval":"00:00:00"},{"probe":"relative"},{"unexpected":"field"}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                validate(dict(self.c,**changes))
    def test_read_checks_identity_contract_and_exact_source(self):
        from resolver.wan_controller_helper import read
        transport=Mock(return_value=b"*A,true,5\n"+self.source)
        state=read(self.c,transport)
        self.assertEqual(state,("*A",True,5,self.source))
        command=transport.call_args.args[1]
        for fragment in ('/system identity get name','CCR-Core','name="wan"','name="controller"','on-event','interval','policy'):
            self.assertIn(fragment,command)
        for raw in (b"*A,true,5\nother\n",b"bad,true,5\n"+self.source,b"*A,maybe,5\n"+self.source,b"*A,true,-1\n"+self.source,b"broken"):
            transport.return_value=raw
            with self.assertRaises(ValueError):
                read(self.c,transport)
    def test_enable_compares_script_and_scheduler_before_single_write(self):
        transport=Mock(return_value=b"enabled\n")
        before=("*A",True,5,self.source)
        self.assertTrue(enable(self.c,before,transport))
        command=transport.call_args.args[1]
        self.assertIn('[:tostr $s] != "*A"',command)
        self.assertIn('run-count] != 5',command)
        self.assertIn('script changed',command)
        self.assertIn("".join(chr(92)+format(b,"02X") for b in self.source[:-1]),command)
        self.assertEqual(command.count("/system scheduler set"),1)
        self.assertNotIn(self.source.decode().strip(),command)
        transport.reset_mock()
        for state in (("*A",False,5,self.source),("invalid",True,5,self.source),("*A",True,-1,self.source),("*A",True,True,self.source),("*A",True,5,b"no newline")):
            self.assertFalse(enable(self.c,state,transport))
        transport.assert_not_called()
        transport.return_value=b"unexpected"
        self.assertFalse(enable(self.c,before,transport))
    def test_observe_requires_exact_health_and_state(self):
        before=("*A",True,5,self.source)
        after=("*A",False,6,self.source)
        self.assertEqual(observe(self.c,lambda _:before,lambda _:"primary_failed_backup_healthy_client_failed",lambda:False),"ready")
        self.assertEqual(observe(self.c,lambda _:after,lambda _:"client_healthy_backup_active",lambda:False),"healthy")
        self.assertEqual(observe(self.c,lambda _:before,lambda _:"client_healthy_backup_active",lambda:False),"blocked")
        reader=Mock(side_effect=OSError)
        self.assertEqual(observe(self.c,reader,stop=lambda:True),"blocked")
        reader.assert_not_called()
        self.assertEqual(observe(self.c,reader,stop=lambda:False),"blocked")
    def test_ssh_uses_fixed_config_and_strict_host_key(self):
        from unittest.mock import patch
        from resolver import wan_controller_helper as w
        from resolver.ssh_transport import SSHResult
        ok=SSHResult(exit_code=0,stdout=b"state",stderr=b"",timed_out=False)
        with patch("resolver.ssh_transport.run_ssh_alias",return_value=ok) as run:
            self.assertEqual(w.ssh(self.c,"read"),b"state")
            self.assertEqual(run.call_args.args[0],Path("/etc/infraops/wan-ssh.conf"))
            self.assertEqual(run.call_args.args[1],"core")
            self.assertEqual(run.call_args.args[2],"read")
            self.assertEqual(run.call_args.kwargs["timeout"],8)
            run.return_value=SSHResult(exit_code=0,stdout=b"x"*65537,stderr=b"",timed_out=False)
            with self.assertRaises(ValueError):
                w.ssh(self.c,"read")
    def test_expiring_acceptance_binds_exact_contract(self):
        import hashlib
        import json
        import tempfile
        import stat
        from pathlib import Path
        from unittest.mock import patch
        from resolver import wan_controller_helper as w
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"acceptance.json"
            record={"contract_sha256":hashlib.sha256(json.dumps(self.c,sort_keys=True,separators=(",",":")).encode()).hexdigest(),"accepted_at":100,"expires_at":200,"isolated_test_passed":True,"exclusive_change_window":True}
            with patch.object(w.os,"fstat",return_value=Mock(st_mode=stat.S_IFREG|0o600,st_uid=0)),patch.object(w.time,"time",return_value=150):
                path.write_text(json.dumps(record))
                self.assertTrue(w.write_accepted(self.c,path))
                self.assertFalse(w.write_accepted(dict(self.c,identity="other"),path))
                for changes in ({"expires_at":150},{"accepted_at":151},{"exclusive_change_window":False},{"isolated_test_passed":1},{"expires_at":100000}):
                    path.write_text(json.dumps(dict(record,**changes)))
                    self.assertFalse(w.write_accepted(self.c,path))
            path.unlink()
            self.assertFalse(w.write_accepted(self.c,path))
