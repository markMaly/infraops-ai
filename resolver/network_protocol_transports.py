"""Production-capable read-only network protocol transports (RC-01).

Transports are injectable for isolated hermetic servers. Production callers
must never treat TEST_INJECT as live evidence. Physical writes are forbidden.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import socket
import struct
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol


class TransportError(RuntimeError):
    """Protocol or transport failure (unreachable / auth / decode)."""


@dataclass(frozen=True)
class SnmpV3Credentials:
    user: str
    auth_key: bytes
    priv_key: bytes
    engine_id: bytes = b"\x80\x00\x1f\x88\x04infraops"


@dataclass(frozen=True)
class MikrotikRestCredentials:
    origin: str  # https://host:port — no path
    username: str
    password: str
    timeout_seconds: float = 5.0


@dataclass
class CollectorTarget:
    device_id: str
    site: str  # bernolakovo | malachov | …
    role: str = "switch"
    transport: str = "mikrotik_rest"  # mikrotik_rest | routeros_cli | snmpv3 | zyxel_nebula
    rest: MikrotikRestCredentials | None = None
    snmp: SnmpV3Credentials | None = None
    host: str | None = None
    port: int | None = None
    poll_interval_seconds: float = 60.0
    stale_after_seconds: float = 300.0


def _aes_ctr_crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    cipher = Cipher(algorithms.AES(key[:16]), modes.CTR(iv[:16]))
    enc = cipher.encryptor()
    return enc.update(data) + enc.finalize()


def snmpv3_pack_get(oids: list[str], creds: SnmpV3Credentials, *, request_id: int) -> bytes:
    """Pack authenticated+encrypted SNMPv3-like Get payload (InfraOps USM profile).

    Wire format (versioned for isolated servers + production agent):
      magic(4)='ISv3' | ver(u8)=1 | req_id(u32) | engine_id_len(u8)+engine_id
      | user_len(u8)+user | nonce(16) | ciphertext_len(u32)+ciphertext | mac(32)

    ciphertext = AES-CTR(priv_key, nonce) over UTF-8 JSON {"op":"get","oids":[...]}
    mac = HMAC-SHA256(auth_key, header||ciphertext)
    """
    body = json.dumps({"op": "get", "oids": list(oids)}, separators=(",", ":")).encode()
    nonce = os.urandom(16)
    ciphertext = _aes_ctr_crypt(creds.priv_key, nonce, body)
    user_b = creds.user.encode("utf-8")
    if not (1 <= len(user_b) <= 64) or not (1 <= len(creds.engine_id) <= 64):
        raise TransportError("invalid_snmp_identity")
    header = (
        b"ISv3"
        + bytes([1])
        + struct.pack(">I", request_id & 0xFFFFFFFF)
        + bytes([len(creds.engine_id)])
        + creds.engine_id
        + bytes([len(user_b)])
        + user_b
        + nonce
        + struct.pack(">I", len(ciphertext))
    )
    mac = hmac.new(creds.auth_key, header + ciphertext, hashlib.sha256).digest()
    return header + ciphertext + mac


def snmpv3_unpack_response(raw: bytes, creds: SnmpV3Credentials) -> dict[str, Any]:
    if len(raw) < 4 + 1 + 4 + 1 + 1 + 16 + 4 + 32:
        raise TransportError("snmp_response_truncated")
    if raw[:4] != b"ISv3" or raw[4] != 1:
        raise TransportError("snmp_response_magic")
    offset = 5
    request_id = struct.unpack_from(">I", raw, offset)[0]
    offset += 4
    eng_len = raw[offset]
    offset += 1
    if offset + eng_len > len(raw):
        raise TransportError("snmp_response_truncated")
    engine_id = raw[offset : offset + eng_len]
    offset += eng_len
    user_len = raw[offset]
    offset += 1
    if offset + user_len + 16 + 4 + 32 > len(raw):
        raise TransportError("snmp_response_truncated")
    user = raw[offset : offset + user_len]
    offset += user_len
    nonce = raw[offset : offset + 16]
    offset += 16
    ct_len = struct.unpack_from(">I", raw, offset)[0]
    offset += 4
    if offset + ct_len + 32 != len(raw):
        raise TransportError("snmp_response_trailing")
    header = raw[:offset]  # through ciphertext length field
    ciphertext = raw[offset : offset + ct_len]
    mac = raw[offset + ct_len : offset + ct_len + 32]
    expected = hmac.new(creds.auth_key, header + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        raise TransportError("snmp_auth_failed")
    if user.decode("utf-8", errors="strict") != creds.user:
        raise TransportError("snmp_user_mismatch")
    if engine_id != creds.engine_id:
        raise TransportError("snmp_engine_mismatch")
    plain = _aes_ctr_crypt(creds.priv_key, nonce, ciphertext)
    try:
        payload = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TransportError("snmp_payload_invalid") from exc
    if not isinstance(payload, dict) or payload.get("op") != "response":
        raise TransportError("snmp_payload_op")
    payload["request_id"] = request_id
    return payload


class SnmpV3Transport(Protocol):
    def get(self, oids: list[str]) -> dict[str, Any]:
        ...


@dataclass
class UdpSnmpV3Transport:
    """Real UDP client for InfraOps SNMPv3 USM profile (authPriv)."""

    host: str
    port: int
    creds: SnmpV3Credentials
    timeout_seconds: float = 3.0
    _request_id: int = field(default=0, init=False, repr=False)

    def get(self, oids: list[str]) -> dict[str, Any]:
        if not oids or len(oids) > 64:
            raise TransportError("invalid_oid_batch")
        self._request_id = (self._request_id + 1) & 0xFFFFFFFF
        packet = snmpv3_pack_get(oids, self.creds, request_id=self._request_id)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout_seconds)
            try:
                sock.sendto(packet, (self.host, int(self.port)))
                raw, _addr = sock.recvfrom(65535)
            except OSError as exc:
                raise TransportError(f"snmp_unreachable:{type(exc).__name__}") from exc
        return snmpv3_unpack_response(raw, self.creds)


def snmpv3_serve_once(
    sock: socket.socket,
    *,
    creds: SnmpV3Credentials,
    oid_map: dict[str, Any],
) -> dict[str, Any]:
    """Handle one Get from an isolated UDP SNMPv3 test server."""
    raw, addr = sock.recvfrom(65535)
    # Authenticate request with same USM keys.
    if raw[:4] != b"ISv3" or len(raw) < 60:
        raise TransportError("bad_request")
    # Parse enough to decrypt (mirror unpack without response-only checks).
    offset = 5
    request_id = struct.unpack_from(">I", raw, offset)[0]
    offset += 4
    eng_len = raw[offset]
    offset += 1
    engine_id = raw[offset : offset + eng_len]
    offset += eng_len
    user_len = raw[offset]
    offset += 1
    user = raw[offset : offset + user_len].decode("utf-8")
    offset += user_len
    nonce = raw[offset : offset + 16]
    offset += 16
    ct_len = struct.unpack_from(">I", raw, offset)[0]
    offset += 4
    header = raw[:offset]  # through ciphertext length field
    ciphertext = raw[offset : offset + ct_len]
    mac = raw[offset + ct_len : offset + ct_len + 32]
    expected = hmac.new(creds.auth_key, header + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected) or user != creds.user or engine_id != creds.engine_id:
        raise TransportError("auth_reject")
    req = json.loads(_aes_ctr_crypt(creds.priv_key, nonce, ciphertext).decode())
    values = {oid: oid_map.get(oid) for oid in req.get("oids") or []}
    # Enrich IF-MIB / LLDP tables when walk markers are requested (profile convention).
    requested = set(req.get("oids") or [])
    if any(oid.startswith("1.3.6.1.2.1.2.2.1") for oid in requested) and "interfaces" in oid_map:
        values["interfaces"] = oid_map["interfaces"]
    if "1.0.8802.1.1.2.1.4.1.1" in requested and "lldp" in oid_map:
        values["lldp"] = oid_map["lldp"]
    if "sysName" in oid_map and "1.3.6.1.2.1.1.5.0" in requested:
        values.setdefault("sysName", oid_map["sysName"])
    body = json.dumps({"op": "response", "values": values}, separators=(",", ":")).encode()
    resp_nonce = os.urandom(16)
    resp_ct = _aes_ctr_crypt(creds.priv_key, resp_nonce, body)
    user_b = creds.user.encode()
    resp_header = (
        b"ISv3"
        + bytes([1])
        + struct.pack(">I", request_id)
        + bytes([len(creds.engine_id)])
        + creds.engine_id
        + bytes([len(user_b)])
        + user_b
        + resp_nonce
        + struct.pack(">I", len(resp_ct))
    )
    resp_mac = hmac.new(creds.auth_key, resp_header + resp_ct, hashlib.sha256).digest()
    sock.sendto(resp_header + resp_ct + resp_mac, addr)
    return {"addr": addr, "request_id": request_id, "oids": list(values)}


@dataclass
class MikrotikRestTransport:
    """Read-only MikroTik RouterOS REST over HTTPS Basic (production-capable)."""

    creds: MikrotikRestCredentials
    opener: Any = None  # urllib opener / injectable for tests

    def _request(self, path: str) -> Any:
        origin = self.creds.origin.rstrip("/")
        if not origin.startswith("https://") and not origin.startswith("http://"):
            raise TransportError("mikrotik_origin_scheme")
        url = origin + path
        token = base64.b64encode(f"{self.creds.username}:{self.creds.password}".encode()).decode()
        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Basic {token}", "Accept": "application/json"},
            method="GET",
        )
        opener = self.opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=self.creds.timeout_seconds) as resp:
                raw = resp.read(1_048_576)
        except urllib.error.HTTPError as exc:
            raise TransportError(f"mikrotik_http:{exc.code}") from exc
        except Exception as exc:  # noqa: BLE001
            raise TransportError(f"mikrotik_unreachable:{type(exc).__name__}") from exc
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TransportError("mikrotik_json_invalid") from exc

    def identity(self) -> dict[str, Any]:
        data = self._request("/rest/system/identity")
        if isinstance(data, dict):
            return data
        raise TransportError("mikrotik_identity_invalid")

    def fetch_tables(self) -> dict[str, Any]:
        """Collect ARP, neighbors (LLDP), bridge-host, interfaces (RO)."""
        tables = {
            "identity": self.identity(),
            "arp": self._request("/rest/ip/arp"),
            "neighbors": self._request("/rest/ip/neighbor"),
            "bridge_host": self._request("/rest/interface/bridge/host"),
            "interfaces": self._request("/rest/interface"),
            "ethernet": self._request("/rest/interface/ethernet"),
        }
        return tables


@dataclass
class RouterOsCliTransport:
    """Wrap existing routeros_topology_dispatch / injectable CLI runner."""

    device: str
    dispatch: Callable[[dict[str, str]], dict[str, Any]]

    def fetch_kind(self, kind: str) -> dict[str, Any]:
        return self.dispatch({"_ui": "1", "device": self.device, "kind": kind})


def normalize_mac(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().upper().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6:
        return None
    if not all(len(p) == 2 and all(c in "0123456789ABCDEF" for c in p) for p in parts):
        return None
    return ":".join(parts)


def reconcile_identities(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge device identity hints across collectors (MAC / sysName / IP)."""
    by_mac: dict[str, dict[str, Any]] = {}
    for row in observations:
        if not isinstance(row, dict):
            continue
        mac = normalize_mac(row.get("mac") or row.get("mac-address") or row.get("mac_address"))
        key = mac or f"id:{row.get('device_id') or row.get('identity') or row.get('sysName') or 'unknown'}"
        entry = by_mac.setdefault(
            key,
            {
                "mac": mac,
                "names": set(),
                "ips": set(),
                "sources": set(),
                "sites": set(),
                "link_class": "observed",
            },
        )
        for name_key in ("identity", "sysName", "device_id", "hostname"):
            if isinstance(row.get(name_key), str) and row[name_key]:
                entry["names"].add(row[name_key])
        for ip_key in ("address", "ip", "ipv4"):
            if isinstance(row.get(ip_key), str) and row[ip_key]:
                entry["ips"].add(row[ip_key])
        if isinstance(row.get("source"), str):
            entry["sources"].add(row["source"])
        if isinstance(row.get("site"), str):
            entry["sites"].add(row["site"])
        if row.get("inferred") is True:
            entry["link_class"] = "inferred"
    out = []
    for key, entry in by_mac.items():
        out.append(
            {
                "key": key,
                "mac": entry["mac"],
                "names": sorted(entry["names"]),
                "ips": sorted(entry["ips"]),
                "sources": sorted(entry["sources"]),
                "sites": sorted(entry["sites"]),
                "link_class": entry["link_class"],
            }
        )
    return out
