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


    def test_post_failure_and_unverified_restart(self):
        checker=lambda _:"dependencies_healthy_qa_failed"
        self.api.side_effect=lambda c,m:self.device if m=="GET" else False
        self.assertFalse(apply(self.c,self.api,checker,lambda:False,lambda _:None,lambda:self.c))
        self.api.reset_mock()
        self.api.side_effect=lambda c,m:self.device if m=="GET" else True
        self.assertFalse(apply(self.c,self.api,checker,lambda:False,lambda _:None,lambda:self.c))
        self.assertEqual([x.args[1] for x in self.api.call_args_list].count("POST"),1)

    def test_stop_revocation_and_identity_change_before_post(self):
        checker=lambda _:"dependencies_healthy_qa_failed"
        self.assertFalse(apply(self.c,self.api,checker,Mock(side_effect=[False,False,True]),lambda _:None,lambda:self.c))
        self.assertNotIn("POST",[x.args[1] for x in self.api.call_args_list])
        self.api.reset_mock()
        self.api.side_effect=[self.device,dict(self.device,name="changed")]
        self.assertFalse(apply(self.c,self.api,checker,lambda:False,lambda _:None,lambda:self.c))
        self.assertNotIn("POST",[x.args[1] for x in self.api.call_args_list])

    def test_invalid_contract_and_https_origin(self):
        for changes in ({"id":True},{"id":0},{"id":2147483648},{"protected_ids":[True]},{"protected_ids":"123"},{"restart_contract":"unknown"},{"origin":"http://hc3.example"},{"origin":"https://user:pass@hc3.example"},{"origin":"https://hc3.example/api"},{"origin":"https://hc3.example?x=1"},{"origin":"https://hc3.example#x"},{"ca_file":"relative"},{"password":""},{"name":"x"*1025},{"extra":True}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                validate(dict(self.c,**changes))

    def test_identity_rejects_non_quick_app_and_invalid_response(self):
        for device in (None,[],dict(self.device,id=True),dict(self.device,interfaces="quickApp"),dict(self.device,interfaces=[]),dict(self.device,name="other")):
            self.assertEqual(observe(self.c,lambda c,m:device,lambda _:"dependencies_healthy_qa_failed",lambda:False),"blocked")
        self.assertEqual(observe(self.c,Mock(side_effect=OSError),lambda _:"healthy",lambda:False),"blocked")

    def test_https_request_boundary(self):
        import base64
        import json
        import ssl
        from unittest.mock import patch,MagicMock
        from resolver import fibaro_restart_helper as h
        opener=MagicMock()
        response=opener.open.return_value.__enter__.return_value
        response.read.return_value=json.dumps(self.device).encode()
        response.status=200
        context=ssl.create_default_context()
        with patch.object(h.ssl,"create_default_context",return_value=context) as tls,patch.object(h.urllib.request,"build_opener",return_value=opener) as build:
            self.assertEqual(h.request(self.c,"GET"),self.device)
            tls.assert_called_once_with(cafile=None)
            self.assertEqual(context.minimum_version,ssl.TLSVersion.TLSv1_2)
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
            req=opener.open.call_args.args[0]
            self.assertEqual(req.full_url,"https://hc3.example/api/devices/123")
            self.assertIsNone(req.data)
            self.assertEqual(req.get_header("Authorization"),"Basic "+base64.b64encode(b"test:test").decode())
            self.assertEqual(opener.open.call_args.kwargs["timeout"],5)
            self.assertIsInstance(build.call_args.args[1],h.NoRedirect)
            self.assertIsNone(build.call_args.args[1].redirect_request())
            for status in (200,202,204,400,302):
                response.status=status
                self.assertEqual(h.request(self.c,"POST"),status in (200,202,204))
                req=opener.open.call_args.args[0]
                self.assertEqual(req.full_url,"https://hc3.example/api/plugins/restart")
                self.assertEqual(req.get_method(),"POST")
                self.assertEqual(json.loads(req.data),{"id":123})
            with self.assertRaises(ValueError):
                h.request(self.c,"GET")
            response.status=200
            response.read.return_value=b"x"*65537
            with self.assertRaises(ValueError):
                h.request(self.c,"GET")

    def test_private_configuration_and_stop_boundary(self):
        import json
        import os
        import stat
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from resolver import fibaro_restart_helper as h
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"config"
            path.write_text(json.dumps(self.c))
            with patch.object(h.os,"fstat",return_value=Mock(st_mode=stat.S_IFREG|0o600,st_uid=0)):
                self.assertEqual(h.private_config(path),self.c)
            with patch.object(h.os,"fstat",return_value=Mock(st_mode=stat.S_IFREG|0o644,st_uid=0)):
                with self.assertRaises(ValueError):
                    h.private_config(path)
            link=Path(d)/"link"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                h.private_config(link)
            with patch.object(h,"STOPS",(str(path),)),patch("resolver.distributed_stop.distributed_stop_active",return_value=False) as remote:
                self.assertTrue(h.stopped())
                remote.assert_not_called()
                path.unlink()
                self.assertFalse(h.stopped())
                remote.assert_called_once_with("fibaro")
                remote.return_value=True
                self.assertTrue(h.stopped())
