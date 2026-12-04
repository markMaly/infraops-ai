import unittest
from unittest.mock import Mock
from resolver.fibaro_restart_helper import apply,observe,validate

class FibaroRestartHelperTests(unittest.TestCase):
    def setUp(self):
        self.c={"enabled":True,"accepted":True,"critical":False,"origin":"https://hc3.example","id":123,"name":"Plex","type":"com.fibaro.device","username":"test","password":"test","ca_file":None,"probe":"/opt/probe","probe_sha256":"a"*64,"protected_ids":[456],"restart_contract":"plugins-restart-id-v1"}
        self.device={"id":123,"name":"Plex","type":"com.fibaro.device","enabled":True,"interfaces":["quickApp"]}
        self.api=Mock(side_effect=lambda c,m:self.device if m=="GET" else True)
    def test_one_restart_and_verified_health(self):
        checker=Mock(side_effect=["dependencies_healthy_qa_failed","dependencies_healthy_qa_failed","healthy"])
        self.assertTrue(apply(self.c,self.api,checker,lambda:False,lambda _:None,lambda:self.c))
        self.assertEqual([x.args[1] for x in self.api.call_args_list].count("POST"),1)
    def test_healthy_unknown_and_dependencies_failed(self):
        for state in ("healthy","unknown","dependencies_failed"):
            self.api.reset_mock()
            self.assertFalse(apply(self.c,self.api,lambda _:state,lambda:False,reload=lambda:self.c))
            self.assertNotIn("POST",[x.args[1] for x in self.api.call_args_list])
    def test_disabled_wrong_id_and_wrong_type(self):
        for key,value in (("enabled",False),("id",124),("type","other")):
            api=Mock(return_value={**self.device,key:value})
            self.assertEqual(observe(self.c,api,lambda _:"dependencies_healthy_qa_failed",lambda:False),"blocked")
    def test_protected_and_critical(self):
        for changes in ({"critical":True},{"protected_ids":[123]},{"accepted":False}):
            with self.assertRaises(ValueError):
                validate({**self.c,**changes})
    def test_configuration_change_blocks_restart(self):
        self.assertFalse(apply(self.c,self.api,lambda _:"dependencies_healthy_qa_failed",lambda:False,reload=lambda:{**self.c,"id":124}))
        self.assertNotIn("POST",[x.args[1] for x in self.api.call_args_list])
    def test_stop_blocks(self):
        self.assertFalse(apply(self.c,self.api,lambda _:"dependencies_healthy_qa_failed",lambda:True,reload=lambda:self.c))
        self.api.assert_not_called()
