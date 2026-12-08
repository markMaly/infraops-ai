"""Read-only encrypted DNS diagnostics, with pinned destination and verified TLS.

Uses standard TLS trust roots; no insecure fallback, discovery or redirects.
Diagnostic evidence is not recovery authorization.
"""
import ipaddress
import math
import re
import time

LAN=tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
FQDN=re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def validate_encrypted(target):
    required={"role","device","address","name","expected_a","tls_hostname","doh_port","dot_port"}
    if not isinstance(target,dict) or set(target)!=required:
        raise ValueError("Invalid encrypted DNS enrollment")
    if target["role"] not in ("dns1","dns2") or not isinstance(target["device"],str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",target["device"]):
        raise ValueError("Invalid DNS identity")
    if not isinstance(target["address"],str) or not any(ipaddress.IPv4Address(target["address"]) in n for n in LAN):
        raise ValueError("Explicit private IPv4 required")
    for key in ("name","tls_hostname"):
        value=target[key]
        if not isinstance(value,str) or len(value)>253 or not FQDN.fullmatch(value.rstrip(".")):
            raise ValueError("Explicit DNS hostname required")
    for key in ("doh_port","dot_port"):
        if type(target[key]) is not int or not 1<=target[key]<=65535:
            raise ValueError("Invalid encrypted DNS port")
    return dict(target,address=str(ipaddress.IPv4Address(target["address"])),
                expected_a=str(ipaddress.IPv4Address(target["expected_a"])),
                tls_hostname=target["tls_hostname"].rstrip(".").lower(),
                name=target["name"].rstrip(".").lower()+".")


def encrypted_query(target,transport):
    import ssl
    import socket
    import http.client
    import dns.message
    import dns.query
    import dns.rcode
    import dns.rdatatype
    import dns.flags
    import dns.exception
    target=validate_encrypted(target)
    if transport not in ("doh","dot"):
        raise ValueError("Unsupported encrypted transport")
    request=dns.message.make_query(target["name"],dns.rdatatype.A)
    context=ssl.create_default_context()
    try:
        if transport=="dot":
            response=dns.query.tls(request,target["address"],port=target["dot_port"],
                timeout=3,ssl_context=context,server_hostname=target["tls_hostname"])
        else:
            class PinnedHTTPS(http.client.HTTPSConnection):
                def connect(self):
                    raw=socket.create_connection((target["address"],target["doh_port"]),timeout=3)
                    try:
                        self.sock=context.wrap_socket(raw,server_hostname=target["tls_hostname"])
                    except BaseException:
                        raw.close()
                        raise
            connection=PinnedHTTPS(target["tls_hostname"],target["doh_port"],timeout=3,context=context)
            try:
                connection.request("POST","/dns-query",body=request.to_wire(),
                    headers={"Content-Type":"application/dns-message","Accept":"application/dns-message",
                             "Accept-Encoding":"identity","Connection":"close"})
                reply=connection.getresponse()
                if reply.status!=200 or reply.getheader("Content-Type","").split(";")[0].strip().lower()!="application/dns-message" or reply.getheader("Content-Encoding","identity")!="identity":
                    return "http_error"
                body=reply.read(65536)
                if len(body)>65535:
                    return "invalid_response"
                response=dns.message.from_wire(body)
            finally:
                connection.close()
        if not request.is_response(response) or response.flags&dns.flags.TC:
            return "invalid_response"
        code=response.rcode()
        if code!=dns.rcode.NOERROR:
            return dns.rcode.to_text(code).lower()
        answers={r.address for rr in response.answer if rr.name==request.question[0].name and rr.rdtype==dns.rdatatype.A for r in rr}
        return "healthy" if answers=={target["expected_a"]} else "answer_mismatch"
    except ssl.SSLCertVerificationError:
        return "certificate_invalid"
    except (TimeoutError,dns.exception.Timeout):
        return "timeout"
    except (OSError,dns.exception.DNSException,http.client.HTTPException):
        return "unavailable"


def encrypted_observations(entries,*,query=encrypted_query,clock=time.time):
    if not isinstance(entries,list) or len(entries)!=2:
        raise ValueError("Two DNS peers required")
    rows=[validate_encrypted(row) for row in entries]
    if {r["role"] for r in rows}!={"dns1","dns2"} or len({r["address"] for r in rows})!=2 or len({r["device"].lower() for r in rows})!=2 or len({(r["name"],r["expected_a"]) for r in rows})!=1:
        raise ValueError("Distinct peer identities and shared canary required")
    result={}
    for row in rows:
        protocols={}
        for transport in ("doh","dot"):
            started=clock()
            try:
                status=query(dict(row),transport)
            except TimeoutError:
                status="timeout"
            except Exception:
                status="unavailable"
            ended=clock()
            if not all(type(v) in (int,float) and math.isfinite(v) for v in (started,ended)) or started<0 or not 0<=ended-started<=5:
                status="unverified"
            if not isinstance(status,str) or status not in ("healthy","certificate_invalid","answer_mismatch","nxdomain","servfail","refused","http_error","invalid_response","timeout","unavailable","unverified"):
                status="unverified"
            protocols[transport]={"status":status,"healthy":True if status=="healthy" else False if status in ("certificate_invalid","answer_mismatch","nxdomain","servfail","refused","http_error","invalid_response") else None,
                                  "observed":started,"latency_ms":round((ended-started)*1000,3) if type(started) in (int,float) and type(ended) in (int,float) and math.isfinite(ended-started) and ended>=started else None}
        finished=clock()
        for observation in protocols.values():
            stamp=observation["observed"]
            if not all(type(v) in (int,float) and math.isfinite(v) and v>=0 for v in (finished,stamp)) or not 0<=finished-stamp<=15:
                observation.update(status="unverified",healthy=None)
        result[row["role"]]={"device":row["device"],"address":row["address"],"protocols":protocols,
                              "authority":"none","write_authorized":False}
    return result
