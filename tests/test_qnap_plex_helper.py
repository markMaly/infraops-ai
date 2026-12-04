import unittest
from unittest.mock import Mock,patch
from resolver.qnap_plex_helper import plex_apply,plex_application_healthy,plex_observe

class PlexHelperTests(unittest.TestCase):
    def test_start_only_when_ready(self):
        config={"script":"/share/test/PlexMediaServer/plex.sh"}
        runner=Mock()
        self.assertTrue(plex_apply(config,Mock(side_effect=["ready","healthy"]),runner,lambda:False,lambda _:None))
        runner.assert_called_once_with([config["script"],"start"],timeout=30)
    def test_unknown_healthy_and_blocked_never_start(self):
        for state in ("unknown","healthy","blocked"):
            runner=Mock()
            self.assertFalse(plex_apply({},lambda _:state,runner,lambda:False))
            runner.assert_not_called()
    def test_stop_rechecked(self):
        runner=Mock()
        self.assertFalse(plex_apply({},lambda _:"ready",runner,Mock(side_effect=[False,True])))
        runner.assert_not_called()
    def test_no_verified_process(self):
        runner=Mock()
        self.assertFalse(plex_apply({"script":"/fixed"},lambda _:"ready",runner,lambda:False,lambda _:None))
        runner.assert_called_once()

    def test_application_health_requires_exact_identity(self):
        config={"machine_identifier":"0123456789abcdef"}
        for status,body,expected in [
            (200,b'<MediaContainer machineIdentifier="0123456789abcdef" version="1.2"/>',True),
            (200,b'<MediaContainer machineIdentifier="different" version="1.2"/>',False),
            (200,b'<MediaContainer machineIdentifier="0123456789abcdef"/>',False),
            (302,b'<MediaContainer machineIdentifier="0123456789abcdef" version="1.2"/>',False),
            (200,b'not xml',False),
            (200,b'<!DOCTYPE test><MediaContainer/>',False),
            (200,b'x'*8193,False)]:
            with self.subTest(status=status,body=body[:40]):
                conn=Mock()
                conn.getresponse.return_value.status=status
                conn.getresponse.return_value.read.return_value=body
                factory=Mock(return_value=conn)
                self.assertEqual(plex_application_healthy(config,factory),expected)
                factory.assert_called_once_with("127.0.0.1",32400,timeout=3)
                conn.request.assert_called_once_with("GET","/identity",headers={"Accept":"application/xml","Connection":"close"})
                conn.close.assert_called_once()
    def test_running_process_is_not_enough_and_duplicates_are_blocked(self):
        from pathlib import Path
        config={"install_path":"/share/test/PlexMediaServer","script":"/share/test/PlexMediaServer/start","storage_check":"/fixed/check"}
        executable=config["install_path"]+"/Plex Media Server"
        values={"Enable":"TRUE","Install_path":config["install_path"],"Shell":config["script"]}
        with patch("resolver.qnap_plex_helper.stopped",return_value=False),patch("resolver.qnap_plex_helper.plex_config",return_value=config),patch("resolver.qnap_plex_helper.qpkg_value",side_effect=values.get),patch("resolver.qnap_plex_helper.run",return_value="healthy"),patch("resolver.qnap_plex_helper.Path.iterdir",return_value=[Path("/proc/100")]) as proc,patch("resolver.qnap_plex_helper.os.readlink",return_value=executable),patch("resolver.qnap_plex_helper.plex_application_healthy",return_value=False) as health:
            self.assertEqual(plex_observe(config),"blocked")
            health.return_value=True
            self.assertEqual(plex_observe(config),"healthy")
            proc.return_value=[Path("/proc/100"),Path("/proc/200")]
            self.assertEqual(plex_observe(config),"blocked")
    def test_stop_after_start_blocks_success(self):
        runner=Mock()
        self.assertFalse(plex_apply({"script":"/fixed"},lambda _:"ready",runner,Mock(side_effect=[False,False,True]),lambda _:None))
        runner.assert_called_once()

    def test_absent_process_requires_definite_connection_refusal(self):
        from pathlib import Path
        c={"install_path":"/share/test/PlexMediaServer","script":"/fixed","storage_check":"/check"}
        values={"Enable":"TRUE","Install_path":c["install_path"],"Shell":c["script"]}
        with patch("resolver.qnap_plex_helper.stopped",return_value=False),patch("resolver.qnap_plex_helper.plex_config",return_value=c),patch("resolver.qnap_plex_helper.qpkg_value",side_effect=values.get),patch("resolver.qnap_plex_helper.run",return_value="healthy"),patch("resolver.qnap_plex_helper.Path.iterdir",return_value=[Path("/proc/self"),Path("/proc/100")]),patch("resolver.qnap_plex_helper.os.readlink",side_effect=FileNotFoundError),patch("resolver.qnap_plex_helper.socket.create_connection") as connect:
            connect.side_effect=ConnectionRefusedError
            self.assertEqual(plex_observe(c),"ready")
            connect.side_effect=TimeoutError
            self.assertEqual(plex_observe(c),"blocked")
            connect.side_effect=None
            connect.return_value.__enter__=Mock()
            connect.return_value.__exit__=Mock(return_value=False)
            self.assertEqual(plex_observe(c),"blocked")
    def test_unknown_process_or_storage_state_blocks(self):
        from pathlib import Path
        c={"install_path":"/share/test/PlexMediaServer","script":"/fixed","storage_check":"/check"}
        values={"Enable":"TRUE","Install_path":c["install_path"],"Shell":c["script"]}
        with patch("resolver.qnap_plex_helper.stopped",return_value=False) as stop,patch("resolver.qnap_plex_helper.plex_config",return_value=c) as config,patch("resolver.qnap_plex_helper.qpkg_value",side_effect=values.get),patch("resolver.qnap_plex_helper.run",return_value="healthy") as runner,patch("resolver.qnap_plex_helper.Path.iterdir",return_value=[Path("/proc/100")]),patch("resolver.qnap_plex_helper.os.readlink") as exe,patch("resolver.qnap_plex_helper.socket.create_connection") as connect:
            exe.side_effect=PermissionError
            self.assertEqual(plex_observe(c),"blocked")
            exe.side_effect=None
            exe.return_value="/other/Plex Media Server"
            self.assertEqual(plex_observe(c),"blocked")
            runner.return_value="degraded"
            self.assertEqual(plex_observe(c),"blocked")
            values["Enable"]="FALSE"
            self.assertEqual(plex_observe(c),"blocked")
            config.return_value={}
            self.assertEqual(plex_observe(c),"blocked")
            stop.return_value=True
            self.assertEqual(plex_observe(c),"blocked")
            connect.assert_not_called()
    def test_config_pins_executable_hash_and_package_path(self):
        import hashlib
        import json
        import tempfile
        from pathlib import Path
        from resolver.qnap_plex_helper import plex_config
        with tempfile.TemporaryDirectory() as d:
            base=Path(d).resolve()
            root=base/"PlexMediaServer"
            root.mkdir()
            script=root/"start"
            checker=base/"check"
            for p in (script,checker):
                p.write_bytes(b"fixture")
                p.chmod(0o700)
            digest=hashlib.sha256(b"fixture").hexdigest()
            c=dict(enabled=True,accepted=True,install_path=str(root),script=str(script),script_sha256=digest,storage_check=str(checker),storage_check_sha256=digest,machine_identifier="a"*32)
            cfg=base/"config.json"
            with patch("resolver.qnap_plex_helper.trusted_file",side_effect=lambda p,*args:Path(p)):
                cfg.write_text(json.dumps(c))
                self.assertEqual(plex_config(cfg),c)
                for changes in ({"accepted":False},{"machine_identifier":"short"},{"script_sha256":"0"*64},{"install_path":str(base)}):
                    cfg.write_text(json.dumps(dict(c,**changes)))
                    with self.assertRaises(ValueError):
                        plex_config(cfg)
    def test_trusted_file_rejects_relative_symlink_and_public_config(self):
        import stat
        from pathlib import Path
        from types import SimpleNamespace
        from resolver.qnap_plex_helper import trusted_file
        with self.assertRaises(ValueError):
            trusted_file("relative")
        p=Path("/fixed/secret")
        with patch("pathlib.Path.resolve",return_value=p),patch("pathlib.Path.lstat",return_value=SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=0)):
            self.assertEqual(trusted_file(p,True),p)
        with patch("pathlib.Path.resolve",return_value=Path("/other")):
            with self.assertRaises(ValueError):
                trusted_file(p)
        for mode,uid in ((0o644,0),(0o622,0),(0o600,1000)):
            with patch("pathlib.Path.resolve",return_value=p),patch("pathlib.Path.lstat",return_value=SimpleNamespace(st_mode=stat.S_IFREG|mode,st_uid=uid)):
                with self.assertRaises(ValueError):
                    trusted_file(p,True)
    def test_local_stop_overrides_distributed_permission(self):
        from resolver.qnap_plex_helper import stopped
        with patch("resolver.qnap_plex_helper.os.lstat",side_effect=FileNotFoundError),patch("resolver.distributed_stop.distributed_stop_active",return_value=False) as remote:
            self.assertFalse(stopped())
            remote.assert_called_once_with("plex")
            remote.return_value=True
            self.assertTrue(stopped())
        with patch("resolver.qnap_plex_helper.os.lstat",return_value=object()),patch("resolver.distributed_stop.distributed_stop_active") as remote:
            self.assertTrue(stopped())
            remote.assert_not_called()
        with patch("resolver.qnap_plex_helper.os.lstat",side_effect=PermissionError):
            self.assertTrue(stopped())
