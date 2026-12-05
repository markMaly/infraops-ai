"""Read-only probes for explicitly enrolled HTTPS endpoints."""
import base64
import json
import ssl
import time
import urllib.request
from urllib.parse import urlsplit

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def read_bounded_response(response, deadline, limit=1048576):
    # read1 returns after an underlying read instead of waiting for a full buffer.
    # Keep the socket inactivity timeout as well as a monotonic body deadline.
    body=bytearray()
    while True:
        if time.monotonic()>=deadline:
            raise TimeoutError('Integration response deadline exceeded')
        chunk=response.read1(min(65536,limit+1-len(body)))
        if time.monotonic()>=deadline:
            raise TimeoutError('Integration response deadline exceeded')
        if not chunk:
            return bytes(body)
        body.extend(chunk)
        if len(body)>limit:
            return None


def basic_probe(integration, enrolled_endpoint, ca_file=None):
    paths = {"fibaro": "/api/devices", "mikrotik": "/rest/system/identity"}
    path = paths[integration]
    parsed = urlsplit(enrolled_endpoint)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ValueError("Invalid enrolled HTTPS origin")
    origin = enrolled_endpoint.rstrip("/")
    context = ssl.create_default_context(cafile=ca_file)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))
    def probe(profile):
        if profile["endpoint"].rstrip("/") != origin:
            return False
        credentials = (profile["username"] + ":" + profile["password"]).encode("utf-8")
        request = urllib.request.Request(origin + path, headers={
            "Authorization": "Basic " + base64.b64encode(credentials).decode("ascii"),
            "Accept": "application/json"
        }, method="GET")
        deadline=time.monotonic()+10
        with opener.open(request, timeout=5) as response:
            if response.status != 200:
                return False
            raw = read_bounded_response(response, deadline)
            if raw is None:
                return False
            data = json.loads(raw)
            return isinstance(data, list) if integration == "fibaro" else (
                isinstance(data, list) and bool(data) and isinstance(data[0], dict) and "name" in data[0])
    return probe


def token_probe(integration, enrolled_endpoint, ca_file=None):
    paths = {"technitium": "/api/user/session/get", "cloudflare": "/client/v4/user/tokens/verify"}
    path = paths[integration]
    parsed = urlsplit(enrolled_endpoint)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ValueError("Invalid enrolled HTTPS origin")
    if integration == "cloudflare" and (parsed.hostname != "api.cloudflare.com" or parsed.port not in (None, 443)):
        raise ValueError("Invalid Cloudflare API origin")
    origin = enrolled_endpoint.rstrip("/")
    context = ssl.create_default_context(cafile=ca_file)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))
    def probe(profile):
        if profile["endpoint"].rstrip("/") != origin:
            return False
        request = urllib.request.Request(origin + path, headers={
            "Authorization": "Bearer " + profile["token"],
            "Accept": "application/json"
        }, method="GET")
        deadline=time.monotonic()+10
        with opener.open(request, timeout=5) as response:
            if response.status != 200:
                return False
            raw = read_bounded_response(response, deadline)
            if raw is None:
                return False
            data = json.loads(raw)
            if not isinstance(data, dict):
                return False
            if integration == "cloudflare":
                return data.get("success") is True and isinstance(data.get("result"), dict) and data["result"].get("status") == "active"
            return data.get("status") == "ok"
    return probe
