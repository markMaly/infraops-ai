"""Loopback-only fault fixtures. No configurable destination or device credentials."""
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread


@contextmanager
def outage(service):
    failed = set()

    class Endpoint(BaseHTTPRequestHandler):
        def do_GET(self):
            name = self.path.lstrip("/")
            offline = name in failed or (name == "plex" and "qnap_ts673a" in failed)
            self.send_response(503 if offline else 200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(name.encode())

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Endpoint) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        worker.start()

        def read(name):
            connection = HTTPConnection(*server.server_address, timeout=2)
            try:
                connection.request("GET", "/" + name)
                response = connection.getresponse()
                if response.read() != name.encode():
                    raise ValueError("unexpected lab target")
                return response.status
            finally:
                connection.close()

        try:
            if read(service) != 200:
                raise RuntimeError("unhealthy baseline")
            failed.add(service)
            yield read
        finally:
            failed.clear()
            server.shutdown()
            worker.join()
