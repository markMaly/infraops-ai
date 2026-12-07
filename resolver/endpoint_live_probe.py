"""Read-only network canaries for explicitly enrolled LAN endpoints.

No discovery, redirects, proxy, credentials, or write authority.
HTTP status alone is not application proof: exact response body digest required.
"""
import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import time

LAN=(ipaddress.ip_network("10.0.0.0/8"),ipaddress.ip_network("172.16.0.0/12"),ipaddress.ip_network("192.168.0.0/16"))
MAX_BODY=65536


def validate_target(target):
    fields={"endpoint","address","port","protocol","path","expected_sha256"}
    if not isinstance(target,dict) or set(target)!=fields:
        raise ValueError("Invalid probe target")
    if not isinstance(target["endpoint"],str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",target["endpoint"]):
        raise ValueError("Invalid endpoint")
    if not isinstance(target["address"],str):
        raise ValueError("Numeric LAN address required")
    address=ipaddress.IPv4Address(target["address"])
    if not any(address in net for net in LAN):
        raise ValueError("Only RFC1918 addresses permitted")
    if type(target["port"]) is not int or not 1<=target["port"]<=65535:
        raise ValueError("Invalid port")
    protocol=target["protocol"]
    if protocol not in ("tcp","http","https"):
        raise ValueError("Invalid protocol")
    if protocol=="tcp":
        if target["path"] is not None or target["expected_sha256"] is not None:
            raise ValueError("TCP is connectivity only")
    elif not isinstance(target["path"],str) or not re.fullmatch(r"/[A-Za-z0-9_./-]{0,255}",target["path"]) or "//" in target["path"] or ".." in target["path"].split("/") or not isinstance(target["expected_sha256"],str) or not re.fullmatch(r"[a-f0-9]{64}",target["expected_sha256"]):
        raise ValueError("Explicit safe canary path and digest required")
    return dict(target,address=str(address))


def direct_probe(target):
    target=validate_target(target)
    address,port=target["address"],target["port"]
    if target["protocol"]=="tcp":
        with socket.create_connection((address,port),timeout=3):
            return True
    if target["protocol"]=="https":
        connection=http.client.HTTPSConnection(address,port,timeout=3,context=ssl.create_default_context())
    else:
        connection=http.client.HTTPConnection(address,port,timeout=3)
    try:
        connection.request("GET",target["path"],headers={"Accept-Encoding":"identity","Connection":"close"})
        response=connection.getresponse()
        if response.status!=200 or response.getheader("Content-Encoding","identity")!="identity":
            return False
        body=response.read(MAX_BODY+1)
        return len(body)<=MAX_BODY and hashlib.sha256(body).hexdigest()==target["expected_sha256"]
    finally:
        connection.close()


def observe(target,*,probe=direct_probe,clock=time.time):
    target=validate_target(target)
    started=clock()
    try:
        value=probe(dict(target))
        if type(value) is not bool:
            value=None
    except Exception:
        value=None
    return {"endpoint":target["endpoint"],"check":target["protocol"],"started":started,
            "observed":clock(),"success":value,
            "application_canary":value if target["protocol"] in ("http","https") else None,
            "authority":"none","write_authorized":False}
