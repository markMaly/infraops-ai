#!/usr/bin/env python3
"""Minimal UDP/TCP DNS test service for the isolated lab.

Answers A records for the lab zone only. Not a production resolver and not a
trust root.
"""
from __future__ import annotations

import os
import socket
import struct
import threading

HOST = os.environ.get("INFRAOPS_LAB_DNS_BIND", "0.0.0.0")
PORT = int(os.environ.get("INFRAOPS_LAB_DNS_PORT", "53"))
ZONE = os.environ.get("INFRAOPS_LAB_DNS_ZONE", "lab.infraops.local").rstrip(".").lower()
RECORDS = {
    f"app.{ZONE}": os.environ.get("INFRAOPS_LAB_DNS_APP_A", "10.90.0.20"),
    f"dep.{ZONE}": os.environ.get("INFRAOPS_LAB_DNS_DEP_A", "10.90.0.22"),
    f"ns.{ZONE}": os.environ.get("INFRAOPS_LAB_DNS_NS_A", "10.90.0.53"),
}


def _decode_name(payload: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    cursor = offset
    end = offset
    seen = 0
    while True:
        if cursor >= len(payload):
            raise ValueError("truncated_name")
        length = payload[cursor]
        if length == 0:
            cursor += 1
            if not jumped:
                end = cursor
            break
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(payload):
                raise ValueError("truncated_pointer")
            pointer = ((length & 0x3F) << 8) | payload[cursor + 1]
            if not jumped:
                end = cursor + 2
            cursor = pointer
            jumped = True
            seen += 1
            if seen > 10:
                raise ValueError("pointer_loop")
            continue
        cursor += 1
        labels.append(payload[cursor : cursor + length].decode("ascii").lower())
        cursor += length
        if not jumped:
            end = cursor
    return ".".join(labels), end


def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.split("."):
        encoded = label.encode("ascii")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def build_response(query: bytes) -> bytes:
    if len(query) < 12:
        return b""
    ident, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", query[:12])
    if qdcount != 1:
        return b""
    try:
        qname, offset = _decode_name(query, 12)
        qtype, qclass = struct.unpack("!HH", query[offset : offset + 4])
    except (ValueError, struct.error):
        return b""
    question = query[12 : offset + 4]
    rcode = 0
    answers = b""
    ancount = 0
    address = RECORDS.get(qname)
    if qtype == 1 and qclass == 1 and address:
        rdata = socket.inet_aton(address)
        answers = (
            b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 30, 4)
            + rdata
        )
        ancount = 1
    elif qname == ZONE or qname.endswith("." + ZONE):
        rcode = 0 if qtype != 1 else 3
    else:
        rcode = 3
    response_flags = 0x8400 | rcode  # QR + AA
    if flags & 0x0100:
        response_flags |= 0x0100
    header = struct.pack("!HHHHHH", ident, response_flags, 1, ancount, 0, 0)
    return header + question + answers


def serve_udp() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    while True:
        data, addr = sock.recvfrom(512)
        reply = build_response(data)
        if reply:
            sock.sendto(reply, addr)


def _tcp_client(conn: socket.socket) -> None:
    try:
        header = conn.recv(2)
        if len(header) < 2:
            return
        (length,) = struct.unpack("!H", header)
        payload = b""
        while len(payload) < length:
            chunk = conn.recv(length - len(payload))
            if not chunk:
                return
            payload += chunk
        reply = build_response(payload)
        if reply:
            conn.sendall(struct.pack("!H", len(reply)) + reply)
    finally:
        conn.close()


def serve_tcp() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    sock.listen(16)
    while True:
        conn, _addr = sock.accept()
        threading.Thread(target=_tcp_client, args=(conn,), daemon=True).start()


def main() -> None:
    threading.Thread(target=serve_tcp, daemon=True).start()
    serve_udp()


if __name__ == "__main__":
    main()
