import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
from resolver.certificate_health import certificate_enrollment,certificate_observe,certificate_collect,certificate_snapshot,certificate_read

class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.spec={"id":"dns1-dot","host":"192.168.7.36","port":853,"server_name":"dns1.example.com","warning_days":14,"ca_file":None}
    def test_expiry_threshold(self):
        for days,status in ((30,"healthy"),(14,"expiring"),(0,"expired")):
            self.assertEqual(certificate_observe(self.spec,lambda s:1000+days*86400,1000)["status"],status)
    def test_cert_errors_and_unavailable(self):
        for code,status in ((9,"not_yet_valid"),(10,"expired"),(62,"hostname_mismatch"),(20,"chain_untrusted")):
            exc=ssl.SSLCertVerificationError("test")
            exc.verify_code=code
            self.assertEqual(certificate_observe(self.spec,Mock(side_effect=exc),1000)["status"],status)
        self.assertEqual(certificate_observe(self.spec,Mock(side_effect=TimeoutError),1000)["status"],"unavailable")
    def test_enrollment(self):
        self.assertEqual(certificate_enrollment([self.spec])["dns1-dot"],self.spec)
        for e in (dict(self.spec,port=22),dict(self.spec,host="https://example.com"),dict(self.spec,warning_days=True),dict(self.spec,ca_file="relative")):
            with self.assertRaises(ValueError):
                certificate_enrollment([e])
        with self.assertRaises(ValueError):
            certificate_enrollment([self.spec,self.spec])
    def test_snapshot_stale_and_removed(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            self.assertEqual(certificate_snapshot(db,1000),[])
            certificate_collect(db,[self.spec],lambda s:1100,1000)
            self.assertEqual(certificate_snapshot(db,1101)[0]["status"],"expired")
            self.assertEqual(certificate_snapshot(db,3000)[0]["status"],"stale")
            certificate_collect(db,[],now=3100)
            self.assertEqual(certificate_snapshot(db,3100),[])
    def test_tls_context_sni_and_expiry(self):
        context=Mock()
        conn=Mock()
        conn.__enter__=Mock(return_value=conn)
        conn.__exit__=Mock(return_value=False)
        tls=Mock()
        tls.__enter__=Mock(return_value=tls)
        tls.__exit__=Mock(return_value=False)
        tls.getpeercert.return_value={"notAfter":"Jan  1 00:00:00 2030 GMT"}
        context.wrap_socket.return_value=tls
        with patch("ssl.create_default_context",return_value=context),patch("socket.create_connection",return_value=conn) as connect:
            self.assertGreater(certificate_read(self.spec),0)
            context.wrap_socket.assert_called_once_with(conn,server_hostname="dns1.example.com")
            connect.assert_called_once_with(("192.168.7.36",853),timeout=5)
