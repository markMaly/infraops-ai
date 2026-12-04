import hashlib
import unittest
from resolver.docker_recovery import docker_operation_matches

class DockerOperationTests(unittest.TestCase):
    def setUp(self):
        self.container="b"*64
        self.dispatch=hashlib.sha256(b"incident:docker:2").hexdigest()
        self.case={"id":"incident","generation":2,"attempts":1,"operation":self.dispatch}
        self.op={"id":self.dispatch,"kind":"automatic_docker_start","status":"executed","approval_source":"full_auto","request":{"selector":"alloy","operation":"Start stopped container"},"before":{"id":self.container,"running":False,"status":"exited"},"results":{"transaction_status":"process_verified","process_verified":True}}
    def matches(self,op=None,case=None,container=None):
        return docker_operation_matches(self.op if op is None else op,self.case if case is None else case,"alloy",self.container if container is None else container)
    def test_exact_dispatch(self):
        self.assertTrue(self.matches())
    def test_wrong_generation_or_attempt(self):
        for changes in ({"generation":1},{"attempts":2},{"operation":"c"*64},{"attempts":True}):
            self.assertFalse(self.matches(case=dict(self.case,**changes)))
    def test_wrong_audit_or_container(self):
        for changes in ({"id":"c"*64},{"approval_source":"manual"},{"status":"pending"},{"before":dict(self.op["before"],running=True)},{"request":dict(self.op["request"],selector="loki")},{"results":{}},{"results":None}):
            self.assertFalse(self.matches(op=dict(self.op,**changes)))
        self.assertFalse(self.matches(container="c"*64))
