import unittest
from unittest.mock import Mock
from resolver.certbot_helper import certbot_helper_apply,certbot_helper_status

class CertbotHelperTests(unittest.TestCase):
    def setUp(self):
        self.config={"lineage":"dns1.example.com","warning_days":14}
        self.now=1000000
        self.before=self.now+86400
        self.after=self.now+90*86400
    def test_existing_lineage_only(self):
        runner=Mock(return_value=Mock(returncode=0))
        reader=Mock(side_effect=[self.before,self.before,self.after])
        self.assertTrue(certbot_helper_apply(self.config,reader,runner,lambda:False,lambda:self.now))
        self.assertEqual(runner.call_args.args[0],["/usr/bin/certbot","renew","--cert-name","dns1.example.com","--non-interactive"])
    def test_noop_is_not_success(self):
        self.assertFalse(certbot_helper_apply(self.config,lambda c:self.before,Mock(return_value=Mock(returncode=0)),lambda:False,lambda:self.now))
    def test_healthy_not_renewed(self):
        runner=Mock()
        self.assertFalse(certbot_helper_apply(self.config,lambda c:self.after,runner,lambda:False,lambda:self.now))
        runner.assert_not_called()
    def test_stop(self):
        runner=Mock()
        self.assertFalse(certbot_helper_apply(self.config,lambda c:self.before,runner,lambda:True,lambda:self.now))
        runner.assert_not_called()
    def test_untrusted_or_expired_certificate_blocks(self):
        self.assertEqual(certbot_helper_status(self.config,Mock(side_effect=OSError),self.now),"blocked")
        self.assertEqual(certbot_helper_status(self.config,lambda c:self.now-1,self.now),"blocked")
    def test_renewal_failure(self):
        self.assertFalse(certbot_helper_apply(self.config,lambda c:self.before,Mock(return_value=Mock(returncode=1)),lambda:False,lambda:self.now))


    def test_stop_revoked_before_renewal(self):
        runner=Mock()
        self.assertFalse(certbot_helper_apply(self.config,lambda c:self.before,runner,Mock(side_effect=[False,True]),lambda:self.now))
        runner.assert_not_called()

    def test_new_certificate_still_near_expiry_is_not_success(self):
        runner=Mock(return_value=Mock(returncode=0))
        self.assertFalse(certbot_helper_apply(self.config,Mock(side_effect=[self.before,self.before,self.now+2*86400]),runner,lambda:False,lambda:self.now))
        runner.assert_called_once()

    def test_warning_boundary(self):
        self.assertEqual(certbot_helper_status(self.config,lambda c:self.now+14*86400,self.now),"ready")
        self.assertEqual(certbot_helper_status(self.config,lambda c:self.now+14*86400+1,self.now),"healthy")
        self.assertEqual(certbot_helper_status(self.config,lambda c:self.now,self.now),"blocked")


class CertbotBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.config={"enabled":True,"accepted":True,"lineage":"dns1.example.com","host":"127.0.0.1","server_name":"dns1.example.com","port":853,"warning_days":14}
    def test_private_configuration_and_policy_validation(self):
        import json
        import stat
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from resolver import certbot_helper as h
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"config"
            path.write_text(json.dumps(self.config))
            with patch.object(h.os,"fstat",return_value=Mock(st_mode=stat.S_IFREG|0o600,st_uid=0)):
                self.assertEqual(h.certbot_helper_config(path),self.config)
                for changes in ({"enabled":1},{"accepted":False},{"lineage":"--force-renewal"},{"host":"https://example.com"},{"server_name":"bad name"},{"port":80},{"port":True},{"warning_days":0},{"warning_days":31},{"warning_days":True},{"extra":True}):
                    path.write_text(json.dumps(dict(self.config,**changes)))
                    with self.subTest(changes=changes),self.assertRaises(ValueError):
                        h.certbot_helper_config(path)
            with patch.object(h.os,"fstat",return_value=Mock(st_mode=stat.S_IFREG|0o644,st_uid=0)):
                with self.assertRaises(ValueError):
                    h.certbot_helper_config(path)
            link=Path(d)/"link"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                h.certbot_helper_config(link)

    def test_tls_peer_certificate_and_sni(self):
        import ssl
        from unittest.mock import patch,MagicMock
        from resolver import certbot_helper as h
        context=MagicMock()
        connection=MagicMock()
        peer=context.wrap_socket.return_value.__enter__.return_value
        peer.getpeercert.return_value={"notAfter":"Jan  1 00:00:00 2030 GMT"}
        with patch.object(h.ssl,"create_default_context",return_value=context),patch.object(h.socket,"create_connection",return_value=connection) as connect:
            self.assertEqual(h.certbot_helper_expiry(self.config),ssl.cert_time_to_seconds("Jan  1 00:00:00 2030 GMT"))
            self.assertEqual(context.minimum_version,ssl.TLSVersion.TLSv1_2)
            connect.assert_called_once_with(("127.0.0.1",853),timeout=5)
            context.wrap_socket.assert_called_once_with(connection.__enter__.return_value,server_hostname="dns1.example.com")
            context.wrap_socket.side_effect=ssl.SSLCertVerificationError()
            self.assertEqual(h.certbot_helper_status(self.config,h.certbot_helper_expiry,100),"blocked")

    def test_local_and_distributed_stop(self):
        from unittest.mock import patch
        from resolver import certbot_helper as h
        with patch.object(h.os,"lstat",side_effect=FileNotFoundError),patch("resolver.distributed_stop.distributed_stop_active",return_value=False) as remote:
            self.assertFalse(h.certbot_helper_stopped())
            remote.assert_called_once_with("certificate")
            remote.return_value=True
            self.assertTrue(h.certbot_helper_stopped())
        for effect in (None,OSError("denied")):
            with patch.object(h.os,"lstat",side_effect=effect),patch("resolver.distributed_stop.distributed_stop_active") as remote:
                self.assertTrue(h.certbot_helper_stopped())
                remote.assert_not_called()

    def test_cli_status_and_identity_boundary(self):
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from resolver import certbot_helper as h
        with patch.object(h.os,"geteuid",return_value=0),patch.object(h,"certbot_helper_config",return_value=self.config),patch.object(h,"certbot_helper_stopped",return_value=False),patch.object(h,"certbot_helper_status",return_value="ready") as status:
            with patch.object(h.sys,"argv",["helper","status",self.config["lineage"]]),redirect_stdout(io.StringIO()) as out:
                self.assertEqual(h.certbot_helper_main(),0)
                self.assertEqual(out.getvalue().strip(),"ready")
            status.assert_called_once_with(self.config)
            with patch.object(h.sys,"argv",["helper","apply","other.example.com"]),patch.object(h,"certbot_helper_apply") as apply:
                self.assertEqual(h.certbot_helper_main(),1)
                apply.assert_not_called()
        with patch.object(h.os,"geteuid",return_value=1000),patch.object(h,"certbot_helper_config") as config:
            self.assertEqual(h.certbot_helper_main(),1)
            config.assert_not_called()
