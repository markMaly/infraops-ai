import unittest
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
