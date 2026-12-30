#!/usr/bin/env python3
"""Independent lab observers. These probes never treat remediator exit codes as health."""
from __future__ import annotations

import argparse
import json
import socket
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def _result(source: str, healthy: bool, **extra: Any) -> dict[str, Any]:
    payload = {
        "source": source,
        "observed_by": "independent_observer",
        "healthy": bool(healthy),
        "used_remediator_exit_code": False,
        "acceptance_scope": "isolated_lab",
        "production_go": False,
    }
    payload.update(extra)
    return payload


def http_observe(url: str, timeout: float = 2.0) -> dict[str, Any]:
    started = time.monotonic()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            body = json.loads(raw) if raw else {}
            healthy = resp.status == 200 and body.get("healthy") is True
            return _result(
                "http_observe",
                healthy,
                url=url,
                http_status=resp.status,
                body=body,
                rtt_ms=round((time.monotonic() - started) * 1000, 3),
            )
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = {"error": raw[:200]}
        return _result(
            "http_observe",
            False,
            url=url,
            http_status=exc.code,
            body=body,
            rtt_ms=round((time.monotonic() - started) * 1000, 3),
        )
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as exc:
        return _result(
            "http_observe",
            False,
            url=url,
            error=type(exc).__name__,
            rtt_ms=round((time.monotonic() - started) * 1000, 3),
        )


def _encode_qname(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        encoded = label.encode("ascii")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def _decode_name(payload: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    cursor = offset
    end = offset
    while True:
        length = payload[cursor]
        if length == 0:
            cursor += 1
            if not jumped:
                end = cursor
            break
        if length & 0xC0 == 0xC0:
            pointer = ((length & 0x3F) << 8) | payload[cursor + 1]
            if not jumped:
                end = cursor + 2
            cursor = pointer
            jumped = True
            continue
        cursor += 1
        labels.append(payload[cursor : cursor + length].decode("ascii"))
        cursor += length
        if not jumped:
            end = cursor
    return ".".join(labels), end


def dns_query(server: str, name: str, transport: str = "udp", timeout: float = 2.0) -> dict[str, Any]:
    payload = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + _encode_qname(name) + struct.pack("!HH", 1, 1)
    try:
        if transport == "tcp":
            with socket.create_connection((server, 53), timeout=timeout) as sock:
                sock.sendall(struct.pack("!H", len(payload)) + payload)
                header = sock.recv(2)
                if len(header) < 2:
                    raise OSError("short_tcp_header")
                (length,) = struct.unpack("!H", header)
                data = b""
                while len(data) < length:
                    chunk = sock.recv(length - len(data))
                    if not chunk:
                        break
                    data += chunk
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(payload, (server, 53))
                data, _addr = sock.recvfrom(512)
        if len(data) < 12:
            raise OSError("short_dns_response")
        _ident, flags, _qd, ancount, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
        rcode = flags & 0x000F
        answers: list[str] = []
        offset = 12
        _qname, offset = _decode_name(data, offset)
        offset += 4
        for _ in range(ancount):
            _name, offset = _decode_name(data, offset)
            rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
            offset += 10
            rdata = data[offset : offset + rdlength]
            offset += rdlength
            if rtype == 1 and rdlength == 4:
                answers.append(socket.inet_ntoa(rdata))
        healthy = rcode == 0 and bool(answers)
        return _result(
            "dns_query",
            healthy,
            server=server,
            name=name,
            transport=transport,
            rcode=rcode,
            answers=answers,
        )
    except (OSError, TimeoutError, struct.error, ValueError, IndexError) as exc:
        return _result(
            "dns_query",
            False,
            server=server,
            name=name,
            transport=transport,
            error=type(exc).__name__,
        )


def redis_ping(host: str, port: int = 6379, timeout: float = 2.0) -> dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(b"*1\r\n$4\r\nPING\r\n")
            sock.settimeout(timeout)
            data = sock.recv(16)
        return _result("redis_ping", data.startswith(b"+PONG"), host=host, port=port, reply=data.decode("utf-8", "replace"))
    except OSError as exc:
        return _result("redis_ping", False, host=host, port=port, error=type(exc).__name__)


def prometheus_query(base: str, expr: str, timeout: float = 3.0) -> dict[str, Any]:
    url = base.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode({"query": expr})
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        results = (((body.get("data") or {}).get("result")) or [])
        value = None
        if results:
            value = (results[0].get("value") or [None, None])[1]
        healthy = resp.status == 200 and body.get("status") == "success" and value == "1"
        return _result(
            "prometheus_query",
            healthy,
            url=url,
            expr=expr,
            value=value,
            result_count=len(results),
            prometheus_status=body.get("status"),
        )
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as exc:
        return _result("prometheus_query", False, url=url, expr=expr, error=type(exc).__name__)


def prometheus_ready(base: str, timeout: float = 3.0) -> dict[str, Any]:
    url = base.rstrip("/") + "/-/ready"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            healthy = 200 <= resp.status < 300
            return _result("prometheus_query", healthy, url=url, http_status=resp.status, ready=healthy)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return _result("prometheus_query", False, url=url, error=type(exc).__name__, ready=False)


def loki_ready(base: str, timeout: float = 3.0) -> dict[str, Any]:
    url = base.rstrip("/") + "/ready"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", "replace")
            healthy = 200 <= resp.status < 300 and "ready" in text.lower()
            return _result("loki_ready", healthy, url=url, http_status=resp.status, body=text[:80])
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return _result("loki_ready", False, url=url, error=type(exc).__name__)


def grafana_health(base: str, timeout: float = 3.0) -> dict[str, Any]:
    url = base.rstrip("/") + "/api/health"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            healthy = resp.status == 200 and body.get("database") == "ok"
            return _result("grafana_health", healthy, url=url, http_status=resp.status, body=body)
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as exc:
        return _result("grafana_health", False, url=url, error=type(exc).__name__)


def rtt_probe(url: str, samples: int = 5, timeout: float = 3.0) -> dict[str, Any]:
    rtts: list[float] = []
    failures = 0
    for _ in range(samples):
        obs = http_observe(url, timeout=timeout)
        if obs.get("healthy") is True:
            rtts.append(float(obs.get("rtt_ms") or 0.0))
        else:
            failures += 1
    healthy = failures == 0 and bool(rtts)
    median = sorted(rtts)[len(rtts) // 2] if rtts else None
    return _result(
        "rtt_probe",
        healthy,
        url=url,
        samples=samples,
        failures=failures,
        rtts_ms=rtts,
        median_rtt_ms=median,
    )


def packet_probe(url: str, samples: int = 12, timeout: float = 1.0) -> dict[str, Any]:
    successes = 0
    failures = 0
    for _ in range(samples):
        obs = http_observe(url, timeout=timeout)
        if obs.get("healthy") is True:
            successes += 1
        else:
            failures += 1
    return _result(
        "packet_probe",
        successes == samples,
        url=url,
        samples=samples,
        successes=successes,
        failures=failures,
        loss_ratio=round(failures / samples, 3) if samples else 1.0,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Independent isolated-lab observer")
    parser.add_argument("command", choices=[
        "http", "dns", "redis", "prometheus", "prometheus-ready", "loki", "grafana", "rtt", "packet"
    ])
    parser.add_argument("--url")
    parser.add_argument("--server")
    parser.add_argument("--name")
    parser.add_argument("--transport", default="udp")
    parser.add_argument("--host")
    parser.add_argument("--port", type=int, default=6379)
    parser.add_argument("--expr")
    parser.add_argument("--samples", type=int, default=5)
    args = parser.parse_args()
    if args.command == "http":
        out = http_observe(args.url)
    elif args.command == "dns":
        out = dns_query(args.server, args.name, transport=args.transport)
    elif args.command == "redis":
        out = redis_ping(args.host, args.port)
    elif args.command == "prometheus":
        out = prometheus_query(args.url, args.expr)
    elif args.command == "prometheus-ready":
        out = prometheus_ready(args.url)
    elif args.command == "loki":
        out = loki_ready(args.url)
    elif args.command == "grafana":
        out = grafana_health(args.url)
    elif args.command == "rtt":
        out = rtt_probe(args.url, samples=args.samples)
    else:
        out = packet_probe(args.url, samples=args.samples)
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
