"""Loopback-only real socket tests. No production permit or external network."""
import http.client
import json
import socket
import threading
import time
import unittest
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from resolver import stop_authority as authority

class LiveStopAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.server=authority.BoundedStopServer(("127.0.0.1",0),authority.Handler,max_workers=2,requests_per_second=64,burst=64)
        self.port=self.server.server_address[1]
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs={"poll_interval":.02},daemon=True)
        self.thread.start()
        self.addCleanup(self.close_server)
        self.allowed=False
        for p in (patch.object(authority,"clients",return_value={"test":{"token":"a"*64,"scopes":["plex"]}}),patch.object(authority,"permit",side_effect=lambda body,auth,enrollment:self.original_permit(body,auth,enrollment,enabled=lambda:self.allowed))):
            p.start()
            self.addCleanup(p.stop)
    original_permit=staticmethod(authority.permit)
    def close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)
    def request(self):
        conn=http.client.HTTPConnection("127.0.0.1",self.port,timeout=2)
        try:
            body=json.dumps({"client":"test","scope":"plex","nonce":"b"*64})
            conn.request("POST","/v1/permit",body,{"Authorization":"Bearer "+"a"*64})
            response=conn.getresponse()
            return json.loads(response.read()).get("allow") if response.status==200 else None
        except (OSError,http.client.HTTPException):
            return None
        finally:
            conn.close()
    def wait_for(self,predicate,timeout=5):
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            if predicate():
                return
            time.sleep(.02)
        self.fail("Timed out waiting for server state")
    def slots_free(self):
        # Nonblocking acquisition tests capacity without private semaphore fields.
        acquired=0
        try:
            while acquired<2 and self.server.slots.acquire(False):
                acquired+=1
            return acquired
        finally:
            for _ in range(acquired):
                self.server.slots.release()
    def test_saturated_real_connections_fail_closed_and_recover(self):
        sockets=[]
        try:
            for _ in range(2):
                sock=socket.create_connection(("127.0.0.1",self.port),timeout=1)
                sockets.append(sock)
                sock.sendall(b"POST /v1/permit HTTP/1.1\r\n")
            self.wait_for(lambda:self.slots_free()==0)
            self.allowed=True
            with ThreadPoolExecutor(max_workers=8) as pool:
                self.assertTrue(all(result is None for result in pool.map(lambda _:self.request(),range(8))))
            self.allowed=False
        finally:
            for sock in sockets:
                sock.close()
        self.wait_for(lambda:self.slots_free()==2)
        self.assertIs(self.request(),False)
        self.wait_for(lambda:self.slots_free()==2)
        self.allowed=True
        self.assertIs(self.request(),True)
    def test_slow_trickle_releases_slot_by_absolute_deadline(self):
        with socket.create_connection(("127.0.0.1",self.port),timeout=1) as sock:
            sock.sendall(b"POST /v1/permit HTTP/1.1\r\nX-Slow: ")
            self.wait_for(lambda:self.slots_free()==1)
            start=time.monotonic()
            while time.monotonic()-start<4 and self.slots_free()!=2:
                try:
                    sock.sendall(b"x")
                except OSError:
                    break
                time.sleep(.2)
            self.wait_for(lambda:self.slots_free()==2,timeout=1)
            self.assertLess(time.monotonic()-start,5)
        self.assertIs(self.request(),False)


    def test_truncated_body_and_duplicate_authorization_denied(self):
        self.allowed=True
        body=json.dumps({"client":"test","scope":"plex","nonce":"b"*64}).encode()
        auth=b"Authorization: Bearer "+b"a"*64+b"\r\n"
        for extra,size in ((b"",len(body)+1),(auth,len(body))):
            with socket.create_connection(("127.0.0.1",self.port),timeout=2) as sock:
                sock.sendall(b"POST /v1/permit HTTP/1.1\r\nHost: localhost\r\n"+auth+extra+b"Content-Length: "+str(size).encode()+b"\r\n\r\n"+body)
                sock.shutdown(socket.SHUT_WR)
                reply=sock.recv(4096)
                self.assertIn(b" 400 ",reply)
            self.wait_for(lambda:self.slots_free()==2)
        self.assertIs(self.request(),True)
