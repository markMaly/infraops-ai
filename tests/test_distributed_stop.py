import unittest
from unittest.mock import Mock
from resolver.distributed_stop import distributed_stop_active
from resolver.stop_authority import permit

class DistributedStopTests(unittest.TestCase):
    def setUp(self):
        self.c={"client":"host1","token":"a"*64,"origin":"https://stop.example"}
    def test_fresh_permission(self):
        def request(c,n,s):
            return {"client":c["client"],"nonce":n,"scope":s,"allow":True}
        self.assertFalse(distributed_stop_active("plex",lambda:self.c,request))
    def test_denial_and_replay(self):
        for result in ({"allow":False},{"client":"host1","nonce":"a"*64,"scope":"plex","allow":True}):
            self.assertTrue(distributed_stop_active("plex",lambda:self.c,lambda *a:result))
    def test_unreachable_and_slow(self):
        self.assertTrue(distributed_stop_active("plex",lambda:self.c,Mock(side_effect=TimeoutError)))
        self.assertTrue(distributed_stop_active("plex",lambda:self.c,lambda c,n,s:{"client":c["client"],"nonce":n,"scope":s,"allow":True},Mock(side_effect=[0,4])))
    def test_server_scope_auth_and_stop(self):
        body={"client":"host1","nonce":"b"*64,"scope":"plex"}
        enrollment={"host1":{"token":"a"*64,"scopes":["plex"]}}
        auth="Bearer "+"a"*64
        self.assertTrue(permit(body,auth,enrollment,lambda:True)["allow"])
        self.assertFalse(permit(body,auth,enrollment,lambda:False)["allow"])
        self.assertIsNone(permit(body,"wrong",enrollment,lambda:True))
        self.assertIsNone(permit(dict(body,scope="wan"),auth,enrollment,lambda:True))
