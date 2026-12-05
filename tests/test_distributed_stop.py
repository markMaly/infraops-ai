import unittest
import json
import tempfile
import io
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock,patch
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


    def test_invalid_scope_and_loader_failure(self):
        reader=Mock()
        self.assertTrue(distributed_stop_active("invalid",reader))
        reader.assert_not_called()
        self.assertTrue(distributed_stop_active("plex",Mock(side_effect=PermissionError)))
    def test_config_contract_and_permissions(self):
        from resolver.distributed_stop import stop_authority_config
        from resolver.stop_authority import clients
        import os
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"config"
            p.write_text(json.dumps(self.c))
            p.chmod(0o600)
            real=os.fstat
            def owned(fd):
                st=real(fd)
                return SimpleNamespace(st_mode=st.st_mode,st_uid=0)
            with patch("os.fstat",side_effect=owned):
                self.assertEqual(stop_authority_config(p),self.c)
                for data in ({},dict(self.c,origin="http://stop.example"),dict(self.c,client="bad client"),dict(self.c,token="short"),dict(self.c,origin="https://user:pw@stop.example")):
                    p.write_text(json.dumps(data))
                    with self.assertRaises(ValueError):
                        stop_authority_config(p)
                valid={"host1":{"token":"a"*64,"scopes":["plex"]}}
                p.write_text(json.dumps(valid))
                self.assertEqual(clients(p),valid)
                for data in ([],{"host1":{"token":"short","scopes":["plex"]}},{"host1":{"token":"a"*64,"scopes":["bad"]}}):
                    p.write_text(json.dumps(data))
                    with self.assertRaises(ValueError):
                        clients(p)
                p.chmod(0o644)
                for loader in (clients,stop_authority_config):
                    with self.assertRaises(ValueError):
                        loader(p)
            link=Path(d)/"link"
            link.symlink_to(p)
            with self.assertRaises(OSError):
                stop_authority_config(link)
    def test_allow_marker_is_private_and_stop_overrides(self):
        import stat
        from resolver.stop_authority import permit_enabled
        for mode,uid,stopped,expected in [(stat.S_IFREG|0o600,0,False,True),(stat.S_IFREG|0o600,0,True,False),(stat.S_IFREG|0o644,0,False,False),(stat.S_IFLNK|0o600,0,False,False),(stat.S_IFREG|0o600,123,False,False)]:
            with patch("pathlib.Path.lstat",return_value=SimpleNamespace(st_mode=mode,st_uid=uid)),patch("resolver.stop_authority.executor_stop_active",return_value=stopped):
                self.assertEqual(permit_enabled(),expected)
        with patch("pathlib.Path.lstat",side_effect=FileNotFoundError):
            self.assertFalse(permit_enabled())
    def test_http_request_shape_and_bounded_response(self):
        from resolver.distributed_stop import stop_authority_request
        nonce="b"*64
        response=Mock()
        response.__enter__=Mock(return_value=response)
        response.__exit__=Mock(return_value=False)
        response.status=200
        payload={"client":"host1","nonce":nonce,"scope":"plex","allow":True}
        response.read.return_value=json.dumps(payload).encode()
        with patch("urllib.request.build_opener") as factory:
            opener=factory.return_value
            opener.open.return_value=response
            self.assertEqual(stop_authority_request(self.c,nonce,"plex"),payload)
            request=opener.open.call_args.args[0]
            self.assertEqual(request.full_url,"https://stop.example/v1/permit")
            self.assertEqual(request.get_method(),"POST")
            self.assertEqual(request.get_header("Authorization"),"Bearer "+"a"*64)
            self.assertEqual(json.loads(request.data),{k:payload[k] for k in ("client","nonce","scope")})
            response.status=403
            with self.assertRaises(ValueError):
                stop_authority_request(self.c,nonce,"plex")
            response.status=200
            response.read.return_value=b"x"*4097
            with self.assertRaises(ValueError):
                stop_authority_request(self.c,nonce,"plex")
    def test_http_handler_denial_and_success(self):
        from resolver.stop_authority import Handler
        enrollment={"host1":{"token":"a"*64,"scopes":["plex"]}}
        body={"client":"host1","nonce":"b"*64,"scope":"plex"}
        raw=json.dumps(body).encode()
        for path,size,auth,status in [("/bad",len(raw),"",404),("/v1/permit",0,"",400),("/v1/permit",len(raw),"bad",403),("/v1/permit",len(raw),"Bearer "+"a"*64,200)]:
            h=object.__new__(Handler)
            h.path=path
            from email.message import Message
            h.headers=Message()
            h.headers["Content-Length"]=str(size)
            h.headers["Authorization"]=auth
            h.rfile=io.BytesIO(raw)
            h.wfile=io.BytesIO()
            h.send_error=Mock()
            h.send_response=Mock()
            h.send_header=Mock()
            h.end_headers=Mock()
            with patch("resolver.stop_authority.clients",return_value=enrollment):
                h.do_POST()
            if status==200:
                h.send_response.assert_called_once_with(200)
                self.assertEqual(json.loads(h.wfile.getvalue())["nonce"],body["nonce"])
            else:
                h.send_error.assert_called_once_with(status)
    def test_invalid_permit_and_authority_exception(self):
        body={"client":"host1","nonce":"b"*64,"scope":"plex"}
        enrollment={"host1":{"token":"a"*64,"scopes":["plex"]}}
        self.assertIsNone(permit({},"",enrollment))
        self.assertIsNone(permit(dict(body,nonce="bad"),"",enrollment))
        self.assertFalse(permit(body,"Bearer "+"a"*64,enrollment,Mock(side_effect=RuntimeError))["allow"])


    def test_bounded_server_rejects_excess_connections(self):
        from resolver.stop_authority import BoundedStopServer,Handler
        with BoundedStopServer(("127.0.0.1",0),Handler,max_workers=1) as server:
            self.assertTrue(server.slots.acquire(blocking=False))
            with patch.object(server,"shutdown_request") as close:
                server.process_request(Mock(),("127.0.0.1",1))
                close.assert_called_once()
            server.slots.release()
            self.assertTrue(server.slots.acquire(blocking=False))
            server.slots.release()

    def test_rate_limit_and_thread_start_failure_release_slot(self):
        from resolver.stop_authority import BoundedStopServer,Handler
        from http.server import ThreadingHTTPServer
        with BoundedStopServer(("127.0.0.1",0),Handler,max_workers=1,requests_per_second=1,burst=1) as server:
            with patch.object(server,"shutdown_request") as close,patch("resolver.stop_authority.time.monotonic",return_value=server.last_refill),patch.object(ThreadingHTTPServer,"process_request",side_effect=RuntimeError("thread unavailable")):
                with self.assertRaises(RuntimeError):
                    server.process_request(Mock(),("127.0.0.1",1))
                server.process_request(Mock(),("127.0.0.1",1))
                self.assertEqual(close.call_count,2)
                self.assertTrue(server.slots.acquire(blocking=False))
                server.slots.release()

    def test_expired_request_never_returns_permit(self):
        from resolver.stop_authority import Handler
        h=object.__new__(Handler)
        h.path="/v1/permit"
        from email.message import Message
        h.headers=Message()
        h.headers["Content-Length"]="2"
        h.headers["Authorization"]="Bearer "+"a"*64
        h.rfile=io.BytesIO(b"{}")
        h.deadline=0
        h.send_response=Mock()
        with patch("resolver.stop_authority.clients",return_value={}),patch("resolver.stop_authority.permit",return_value={"allow":True}):
            h.do_POST()
        h.send_response.assert_not_called()
        self.assertTrue(h.close_connection)
