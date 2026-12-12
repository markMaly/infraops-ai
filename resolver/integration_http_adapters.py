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


def zyxel_nebula_probe(enrolled_endpoint, ca_file=None):
    """Official Nebula OpenAPI key check against enrolled origin only."""
    parsed = urlsplit(enrolled_endpoint)
    if parsed.scheme != "https" or parsed.hostname != "api.nebula.zyxel.com" or parsed.port not in (None, 443) or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ValueError("Invalid enrolled Nebula origin")
    origin = enrolled_endpoint.rstrip("/")
    context = ssl.create_default_context(cafile=ca_file)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))
    def probe(profile):
        if profile["endpoint"].rstrip("/") != origin:
            return False
        # Site list is documented; absence of sites still proves authentication if HTTP 200 JSON returns.
        request = urllib.request.Request(origin + "/v1/nebula/sites", headers={
            "X-ZyxelNebula-API-Key": profile["api_key"],
            "Accept": "application/json",
            "Content-Type": "application/json",
        }, method="GET")
        deadline = time.monotonic() + 10
        with opener.open(request, timeout=5) as response:
            if response.status != 200:
                return False
            raw = read_bounded_response(response, deadline)
            if raw is None:
                return False
            data = json.loads(raw)
            return isinstance(data, (list, dict))
    return probe


def netatmo_probe(enrolled_endpoint, ca_file=None):
    """Official Netatmo token verification; never enables heating writes."""
    parsed = urlsplit(enrolled_endpoint)
    if parsed.scheme != "https" or parsed.hostname != "api.netatmo.com" or parsed.port not in (None, 443) or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ValueError("Invalid enrolled Netatmo origin")
    origin = enrolled_endpoint.rstrip("/")
    context = ssl.create_default_context(cafile=ca_file)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))
    def probe(profile):
        if profile["endpoint"].rstrip("/") != origin:
            return False
        request = urllib.request.Request(origin + "/api/getuser", headers={
            "Authorization": "Bearer " + profile["access_token"],
            "Accept": "application/json",
        }, method="GET")
        deadline = time.monotonic() + 10
        with opener.open(request, timeout=5) as response:
            if response.status != 200:
                return False
            raw = read_bounded_response(response, deadline)
            if raw is None:
                return False
            data = json.loads(raw)
            return isinstance(data, dict) and (data.get("status") == "ok" or isinstance(data.get("body"), dict))
    return probe


def qnap_probe(enrolled_endpoint, ca_file=None):
    """Authenticate against the enrolled QTS origin; never authorize NAS writes."""
    from urllib.parse import urlencode
    import xml.etree.ElementTree as ET
    import re
    parsed=urlsplit(enrolled_endpoint)
    if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("","/") or parsed.port==0:
        raise ValueError("Invalid enrolled QNAP HTTPS origin")
    origin=enrolled_endpoint.rstrip("/")
    context=ssl.create_default_context(cafile=ca_file)
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=context))
    def probe(profile):
        if profile["endpoint"].rstrip("/")!=origin:
            return False
        body=urlencode({"user":profile["username"],"pwd":base64.b64encode(profile["password"].encode("utf-8")).decode("ascii"),"remme":"0"}).encode("ascii")
        request=urllib.request.Request(origin+"/cgi-bin/authLogin.cgi",data=body,headers={"Content-Type":"application/x-www-form-urlencoded","Cache-Control":"no-store"},method="POST")
        deadline=time.monotonic()+10
        with opener.open(request,timeout=5) as response:
            if response.status!=200:
                return False
            raw=read_bounded_response(response,deadline,65536)
        if not raw or b"\x00" in raw or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
            return False
        try:
            root=ET.fromstring(raw)
        except ET.ParseError:
            return False
        if root.tag!="QDocRoot":
            return False
        def single(name):
            nodes=root.findall(name)
            return nodes[0].text if len(nodes)==1 and not len(nodes[0]) else None
        sid=single("authSid")
        from .qnap_session import SESSION_ID, session_contract, redact_credentials
        if single("authPassed")!="1" or not isinstance(sid,str) or not SESSION_ID.fullmatch(sid):
            return False
        # A partial second-factor challenge is not authenticated evidence.
        factors=root.findall("need_2sv")
        if factors and single("need_2sv")!="0":
            return False
        # Validate the complete original SID; never truncate before identity checks.
        issued=time.time()
        try:
            contract=session_contract(session_id=sid, issued_at=issued, last_activity_at=issued, now=issued)
        except ValueError:
            return False
        if contract.get("alive") is not True or contract.get("destructive_storage_ops") is not False:
            return False
        # End the temporary login session; failure is not a healthy probe.
        # Logout still requires the live sid; never persist credentials in diagnostics.
        _ = redact_credentials({"sid": sid, "password": profile.get("password"), "nested": [{"token": sid}]})
        logout=urllib.request.Request(origin+"/cgi-bin/authLogout.cgi",data=urlencode({"sid":sid}).encode("ascii"),headers={"Content-Type":"application/x-www-form-urlencoded","Cache-Control":"no-store"},method="POST")
        try:
            with opener.open(logout,timeout=5) as response:
                return response.status==200 and read_bounded_response(response,deadline,65536) is not None
        except Exception:
            # Session was created; treat failed logout cleanup as probe failure.
            return False
    return probe
