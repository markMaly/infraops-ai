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
