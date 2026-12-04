import unittest
from unittest.mock import Mock
from resolver.wan_controller_helper import apply,observe,enable

class WanControllerHelperTests(unittest.TestCase):
    def setUp(self):
        self.c={}
        self.before=("*A",True,5,b"script\n")
        self.after=("*A",False,6,b"script\n")
        self.writer=Mock(return_value=True)
        self.checker=Mock(side_effect=["primary_failed_backup_healthy_client_failed","client_healthy_backup_active"])
    def execute(self,reader,stop=lambda:False):
        return apply(self.c,reader,self.checker,self.writer,stop,lambda:self.c,lambda _:None)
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
