import unittest
from unittest.mock import Mock
from resolver.qnap_plex_helper import plex_apply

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
