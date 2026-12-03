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
