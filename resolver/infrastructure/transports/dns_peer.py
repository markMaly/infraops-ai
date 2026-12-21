"""Real UDP/TCP DNS peer verification for multi-step recovery.

Canonical location: ``resolver.infrastructure.transports.dns_peer``.
Prefer ``resolver.dns_transport`` for short imports.

Spins an isolated DNS responder in-process and proves both UDP and TCP
transports return the enrolled canary A record. Observation only — never
mutates Technitium or production DNS. PRODUCTION_* registries stay untouched.
"""
from __future__ import annotations

import socket
import threading
from typing import Callable

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.rdatatype
import dns.rrset


class IsolatedDnsResponder:
    """Minimal authoritative A-record responder on UDP+TCP (same port)."""

    def __init__(self, *, name: str, answer: str, host: str = "127.0.0.1"):
        if not name.endswith("."):
            name = name + "."
        self.name = name.lower()
        self.answer = answer
        self.host = host
        self.port: int | None = None
        self._udp: socket.socket | None = None
        self._tcp: socket.socket | None = None
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self.query_counts = {"udp": 0, "tcp": 0}
        self._lock = threading.Lock()
        # When False, accept sockets stay up but queries get no answer (client TimeoutError).
        # Prefer this over stop/rebind so hermetic clients can pin host:port (AUD-RC-01).
        self._serving = True

    def _build_response(self, request: dns.message.Message) -> dns.message.Message:
        response = dns.message.make_response(request)
        response.flags |= dns.flags.AA
        qname = request.question[0].name
        if str(qname).lower() != self.name:
            response.set_rcode(dns.rcode.NXDOMAIN)
            return response
        if request.question[0].rdtype != dns.rdatatype.A:
            response.set_rcode(dns.rcode.NOERROR)
            return response
        rrset = dns.rrset.from_text(qname, 30, "IN", "A", self.answer)
        response.answer.append(rrset)
        return response

    def _serve_udp(self) -> None:
        assert self._udp is not None
        self._udp.settimeout(0.2)
        while not self._stop.is_set():
            try:
                data, addr = self._udp.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with self._lock:
                    serving = self._serving
                if not serving:
                    continue  # drop — client sees TimeoutError
                request = dns.message.from_wire(data)
                response = self._build_response(request)
                with self._lock:
                    self.query_counts["udp"] += 1
                self._udp.sendto(response.to_wire(), addr)
            except Exception:
                continue

    def _serve_tcp(self) -> None:
        assert self._tcp is not None
        self._tcp.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _addr = self._tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with self._lock:
                    serving = self._serving
                if not serving:
                    continue  # drop — client sees TimeoutError
                with conn:
                    conn.settimeout(1.0)
                    hdr = conn.recv(2)
                    if len(hdr) < 2:
                        continue
                    length = int.from_bytes(hdr, "big")
                    payload = b""
                    while len(payload) < length:
                        chunk = conn.recv(length - len(payload))
                        if not chunk:
                            break
                        payload += chunk
                    request = dns.message.from_wire(payload)
                    response = self._build_response(request)
                    wire = response.to_wire()
                    with self._lock:
                        self.query_counts["tcp"] += 1
                    conn.sendall(len(wire).to_bytes(2, "big") + wire)
            except Exception:
                continue

    def start(self) -> "IsolatedDnsResponder":
        # UDP port 0 and TCP port spaces are independent. Binding UDP first can
        # yield a port whose TCP side is already taken (Errno 98). Bind TCP to
        # an ephemeral port, then UDP on that same port; retry if UDP is busy.
        last_error: OSError | None = None
        for _ in range(16):
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                tcp.bind((self.host, 0))
                port = int(tcp.getsockname()[1])
                udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                udp.bind((self.host, port))
                tcp.listen(8)
            except OSError as exc:
                last_error = exc
                for sock in (udp, tcp):
                    try:
                        sock.close()
                    except OSError:
                        pass
                continue
            self.port = port
            self._udp = udp
            self._tcp = tcp
            self._serving = True
            for target in (self._serve_udp, self._serve_tcp):
                thread = threading.Thread(target=target, daemon=True)
                thread.start()
                self._threads.append(thread)
            return self
        assert last_error is not None
        raise last_error

    def stop(self) -> None:
        self._stop.set()
        for sock in (self._udp, self._tcp):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        self._udp = None
        self._tcp = None
        self._threads = []

    def fail_service(self) -> dict:
        """Isolated DNS outage: drop queries (client TimeoutError). Not answer-field flip.

        Keeps the bound port stable so hermetic clients pinning host:port continue to
        target the same endpoint after restore_service (AUD-RC-01).
        """
        with self._lock:
            self._serving = False
        return {
            "service": "dns",
            "mutation": "drop_queries",
            "port": self.port,
            "serving": False,
        }

    def restore_service(self) -> dict:
        """Restore isolated DNS answers on the same bound port."""
        if self._udp is None and self._tcp is None:
            self._stop = threading.Event()
            self.start()
        with self._lock:
            self._serving = True
        return {
            "service": "dns",
            "mutation": "resume_queries",
            "port": self.port,
            "serving": True,
        }

    def __enter__(self) -> "IsolatedDnsResponder":
        return self.start()

    def __exit__(self, *_exc) -> None:
        self.stop()


def dns_direct_query_port(
    *,
    address: str,
    name: str,
    expected_a: str,
    transport: str,
    port: int,
    timeout: float = 2.0,
) -> bool:
    """Query an isolated DNS responder over UDP or TCP on an explicit port."""
    if transport not in ("udp", "tcp"):
        raise ValueError("unsupported_dns_transport")
    if not name.endswith("."):
        name = name + "."
    request = dns.message.make_query(name, dns.rdatatype.A)
    query: Callable = dns.query.udp if transport == "udp" else dns.query.tcp
    response = query(request, address, port=port, timeout=timeout)
    if not request.is_response(response) or response.rcode() != dns.rcode.NOERROR:
        return False
    if response.flags & dns.flags.TC:
        return False
    values = []
    qname = request.question[0].name
    for rr in response.answer:
        if rr.name == qname and rr.rdtype == dns.rdatatype.A:
            values.extend(r.address for r in rr)
    return set(values) == {expected_a}


def verify_dns_peer_udp_and_tcp(
    *,
    address: str,
    name: str,
    expected_a: str,
    port: int,
) -> dict:
    """Require both UDP and TCP canary answers before DNS→app multi-step continues."""
    udp_ok = dns_direct_query_port(
        address=address, name=name, expected_a=expected_a, transport="udp", port=port
    )
    tcp_ok = dns_direct_query_port(
        address=address, name=name, expected_a=expected_a, transport="tcp", port=port
    )
    return {
        "udp_ok": udp_ok is True,
        "tcp_ok": tcp_ok is True,
        "peer_healthy": udp_ok is True and tcp_ok is True,
        "address": address,
        "port": port,
        "name": name if name.endswith(".") else name + ".",
        "expected_a": expected_a,
        "authority": "none",
        "production_dns_mutated": False,
    }
