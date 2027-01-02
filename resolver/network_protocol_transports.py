"""Production network protocol transports (RFC SNMPv3 USM + MikroTik REST).

BUG-FR-034: production SNMP uses maintained pysnmp RFC 3414 USM authPriv
(engine discovery, auth, privacy, replay protection) — never a proprietary
encrypted-JSON UDP profile.
BUG-FR-035: MikroTik production origins are HTTPS with cert verify and no
unsafe redirects; HTTP is isolated-test only.
Physical writes are forbidden.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol
from urllib.parse import urlsplit


class TransportError(RuntimeError):
    """Protocol or transport failure (unreachable / auth / decode)."""


# Standard SNMP UDP port (BUG-FR-033).
SNMP_DEFAULT_PORT = 161

# IF-MIB / IF-MIB extensions / LLDP-MIB (IEEE 802.1AB).
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_IF_TABLE = "1.3.6.1.2.1.2.2.1"
OID_IF_X_TABLE = "1.3.6.1.2.1.31.1.1.1"
OID_LLDP_REM_TABLE = "1.0.8802.1.1.2.1.4.1.1"

MIKROTIK_REST_ALLOWLIST = frozenset(
    {
        "/rest/system/identity",
        "/rest/ip/arp",
        "/rest/ip/neighbor",
        "/rest/interface/bridge/host",
        "/rest/interface",
        "/rest/interface/ethernet",
        "/rest/interface/ethernet/monitor",
        "/rest/interface/wireless",
        "/rest/interface/wifi",
        "/rest/interface/wifiwave2",
    }
)


@dataclass(frozen=True)
class SnmpV3Credentials:
    """USM credentials — localized keys derived by pysnmp (BUG-FR-032: no truncate/pad)."""

    user: str
    auth_passphrase: str
    priv_passphrase: str
    auth_protocol: str = "SHA"  # MD5 | SHA | SHA224 | SHA256 | SHA384 | SHA512
    priv_protocol: str = "AES"  # DES | AES | AES192 | AES256
    # Optional; when unset, pysnmp performs authoritative engine discovery.
    security_engine_id: str | None = None


@dataclass(frozen=True)
class MikrotikRestCredentials:
    origin: str  # production: https://host[:port]
    username: str
    password: str
    timeout_seconds: float = 5.0
    ca_file: str | None = None
    # BUG-FR-035: HTTP only when explicitly allowed for isolated hermetic tests.
    allow_insecure_http_test: bool = False


@dataclass
class CollectorTarget:
    device_id: str
    site: str  # bernolakovo | malachov | …
    role: str = "switch"
    transport: str = "mikrotik_rest"  # mikrotik_rest | routeros_cli | snmpv3 | zyxel_nebula
    rest: MikrotikRestCredentials | None = None
    snmp: SnmpV3Credentials | None = None
    host: str | None = None
    port: int | None = None  # SNMP default 161 when transport=snmpv3
    poll_interval_seconds: float = 60.0
    stale_after_seconds: float = 300.0


def _deployment_allows_http_test() -> bool:
    markers = {
        (os.environ.get(k) or "").strip().lower()
        for k in ("INFRAOPS_DEPLOYMENT", "INFRAOPS_ENV")
    } - {""}
    return bool(markers) and markers <= {"test", "testing", "lab"}


def _auth_protocol(name: str):
    from pysnmp.hlapi.v3arch.asyncio import (
        usmHMAC128SHA224AuthProtocol,
        usmHMAC192SHA256AuthProtocol,
        usmHMAC256SHA384AuthProtocol,
        usmHMAC384SHA512AuthProtocol,
        usmHMACMD5AuthProtocol,
        usmHMACSHAAuthProtocol,
    )

    mapping = {
        "MD5": usmHMACMD5AuthProtocol,
        "SHA": usmHMACSHAAuthProtocol,
        "SHA224": usmHMAC128SHA224AuthProtocol,
        "SHA256": usmHMAC192SHA256AuthProtocol,
        "SHA384": usmHMAC256SHA384AuthProtocol,
        "SHA512": usmHMAC384SHA512AuthProtocol,
    }
    key = (name or "SHA").strip().upper().replace("-", "")
    if key == "SHA1":
        key = "SHA"
    proto = mapping.get(key)
    if proto is None:
        raise TransportError(f"unsupported_snmp_auth_protocol:{name}")
    return proto


def _priv_protocol(name: str):
    from pysnmp.hlapi.v3arch.asyncio import (
        usmAesCfb128Protocol,
        usmAesCfb192Protocol,
        usmAesCfb256Protocol,
        usmDESPrivProtocol,
    )

    mapping = {
        "DES": usmDESPrivProtocol,
        "AES": usmAesCfb128Protocol,
        "AES128": usmAesCfb128Protocol,
        "AES192": usmAesCfb192Protocol,
        "AES256": usmAesCfb256Protocol,
    }
    key = (name or "AES").strip().upper().replace("-", "")
    proto = mapping.get(key)
    if proto is None:
        raise TransportError(f"unsupported_snmp_priv_protocol:{name}")
    return proto


def _usm_user(creds: SnmpV3Credentials):
    from pysnmp.hlapi.v3arch.asyncio import UsmUserData

    if not isinstance(creds.user, str) or not re.fullmatch(r"[A-Za-z0-9_.:@-]{1,32}", creds.user):
        raise TransportError("invalid_snmp_user")
    if not isinstance(creds.auth_passphrase, str) or len(creds.auth_passphrase) < 8:
        raise TransportError("invalid_snmp_auth_passphrase")
    if not isinstance(creds.priv_passphrase, str) or len(creds.priv_passphrase) < 8:
        raise TransportError("invalid_snmp_priv_passphrase")
    kwargs: dict[str, Any] = {
        "authProtocol": _auth_protocol(creds.auth_protocol),
        "privProtocol": _priv_protocol(creds.priv_protocol),
    }
    if creds.security_engine_id:
        raw = creds.security_engine_id.strip()
        if raw.startswith("0x") or raw.startswith("0X"):
            kwargs["securityEngineId"] = bytes.fromhex(raw[2:])
        else:
            kwargs["securityEngineId"] = raw.encode("utf-8")
    return UsmUserData(creds.user, creds.auth_passphrase, creds.priv_passphrase, **kwargs)


class SnmpV3Transport(Protocol):
    def get(self, oids: list[str]) -> dict[str, Any]:
        ...

    def get_next(self, oids: list[str]) -> dict[str, Any]:
        ...

    def get_bulk(self, oids: list[str], *, non_repeaters: int = 0, max_repetitions: int = 20) -> dict[str, Any]:
        ...


def _oid_to_dotted(oid_obj: Any) -> str:
    try:
        if hasattr(oid_obj, "get_oid"):
            oid_t = oid_obj.get_oid()
        elif hasattr(oid_obj, "getOid"):
            oid_t = oid_obj.getOid()
        else:
            oid_t = oid_obj
        if hasattr(oid_t, "asTuple"):
            return ".".join(str(x) for x in oid_t.asTuple())
        return ".".join(str(x) for x in oid_t)
    except Exception:
        return str(oid_obj)


def _is_snmp_exception_value(val: Any) -> str | None:
    """BUG-FR-039: detect NoSuchObject / NoSuchInstance / EndOfMibView."""
    try:
        from pysnmp.proto.rfc1905 import EndOfMibView, NoSuchInstance, NoSuchObject
    except Exception:  # noqa: BLE001
        NoSuchObject = NoSuchInstance = EndOfMibView = ()  # type: ignore[misc, assignment]
    if isinstance(val, NoSuchObject):
        return "NoSuchObject"
    if isinstance(val, NoSuchInstance):
        return "NoSuchInstance"
    if isinstance(val, EndOfMibView):
        return "endOfMibView"
    rendered = val.prettyPrint() if hasattr(val, "prettyPrint") else str(val)
    lowered = rendered.lower()
    for token in ("nosuchobject", "nosuchinstance", "endofmibview"):
        if token in lowered.replace(" ", "").replace("-", ""):
            if "object" in lowered:
                return "NoSuchObject"
            if "instance" in lowered:
                return "NoSuchInstance"
            return "endOfMibView"
    return None


def speed_mbps_from_if_mib(*, if_high_speed: Any = None, if_speed_bps: Any = None) -> float | None:
    """BUG-FR-037: single explicit unit Mbps (prefer ifHighSpeed; else ifSpeed/1e6).

    BUG-FR-040: ifHighSpeed=0 means unknown / not populated (RFC 2863) — fall back
    to ifSpeed rather than reporting 0 Mbps as a verified link rate.
    """
    for raw in (if_high_speed,):
        if raw is None or raw == "":
            continue
        try:
            high = float(str(raw).strip())
        except (TypeError, ValueError):
            continue
        if high > 0:
            return high
        # high == 0 → fall through to ifSpeed
    if if_speed_bps is None or if_speed_bps == "":
        return None
    try:
        bps = float(str(if_speed_bps).strip())
    except (TypeError, ValueError):
        return None
    if bps < 0:
        return None
    return bps / 1_000_000.0


def _bps_heuristic_to_mbps(amount: float) -> float:
    """BUG-FR-045: unit-less large numbers are treated as bps, not Mbps.

    Vendor APIs often return bare integers in bits/sec (1e8, 1e9). Values at or
    above 10_000 without an explicit unit are interpreted as bps → Mbps.
    Smaller bare numbers stay Mbps (e.g. 100, 1000).
    """
    if amount >= 10_000:
        return amount / 1_000_000.0
    return amount


def parse_link_speed_mbps(raw: Any) -> float | None:
    """Normalize vendor speed strings (e.g. MikroTik 1Gbps) to Mbps."""
    if raw is None or raw == "":
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return _bps_heuristic_to_mbps(float(raw))
    if not isinstance(raw, str):
        return None
    text = raw.strip().lower().replace(" ", "")
    match = re.fullmatch(r"([\d.]+)(gbps|mbps|kbps|g|m|k)?", text)
    if not match:
        return None
    amount = float(match.group(1))
    unit = match.group(2)
    if unit is None:
        # Digit-only string — same bps heuristic as bare numerics.
        return _bps_heuristic_to_mbps(amount)
    if unit in ("gbps", "g"):
        return amount * 1000.0
    if unit in ("mbps", "m"):
        return amount
    if unit in ("kbps", "k"):
        return amount / 1000.0
    return amount


@dataclass
class RfcSnmpV3Transport:
    """RFC 3414 USM authPriv client via pysnmp (engine discovery + replay protection).

    BUG-FR-036: reuses one SnmpEngine + transport target per instance; GETBULK
    repetitions and overall wall-clock deadline are bounded.
    """

    host: str
    port: int = SNMP_DEFAULT_PORT
    creds: SnmpV3Credentials = field(default_factory=lambda: SnmpV3Credentials("x", "x" * 8, "x" * 8))
    timeout_seconds: float = 3.0
    retries: int = 1
    deadline_seconds: float = 15.0
    max_bulk_repetitions: int = 25
    max_walk_rows: int = 256
    _engine: Any = field(default=None, init=False, repr=False)
    _auth: Any = field(default=None, init=False, repr=False)
    _target: Any = field(default=None, init=False, repr=False)
    _deadline_mono: float | None = field(default=None, init=False, repr=False)
    _session_used: bool = field(default=False, init=False, repr=False)
    _loop: Any = field(default=None, init=False, repr=False)
    _loop_thread: Any = field(default=None, init=False, repr=False)
    _lock: Any = field(default_factory=threading.RLock, init=False, repr=False)

    def _require_endpoint(self) -> None:
        if not self.host or not isinstance(self.port, int) or not (1 <= self.port <= 65535):
            raise TransportError("invalid_snmp_endpoint")

    def _begin_operation(self) -> None:
        # BUG-FR-047: deadline bounds one poll/operation, not the transport lifetime.
        self._deadline_mono = time.monotonic() + max(0.5, float(self.deadline_seconds))

    def _arm_deadline(self) -> None:
        if self._deadline_mono is None:
            self._deadline_mono = time.monotonic() + max(0.5, float(self.deadline_seconds))

    def _check_deadline(self) -> None:
        self._arm_deadline()
        if self._deadline_mono is not None and time.monotonic() > self._deadline_mono:
            raise TransportError("snmp_deadline_exceeded")

    def _ensure_loop(self) -> Any:
        # BUG-FR-036: one dedicated asyncio loop for the life of this transport so
        # SnmpEngine/dispatcher stay valid across sequential get/next/bulk calls.
        if self._loop is not None and self._loop.is_running():
            return self._loop
        loop = asyncio.new_event_loop()
        thread = threading.Thread(target=loop.run_forever, name="snmpv3-usm-loop", daemon=True)
        thread.start()
        self._loop = loop
        self._loop_thread = thread
        return loop

    def _run_coro(self, coro: Any) -> Any:
        loop = self._ensure_loop()
        per_cmd = max(1.0, float(self.timeout_seconds) * (2 + max(0, int(self.retries))))
        remaining = None
        if self._deadline_mono is not None:
            remaining = max(0.1, self._deadline_mono - time.monotonic())
        wait = per_cmd if remaining is None else min(per_cmd, remaining)
        fut = asyncio.run_coroutine_threadsafe(coro, loop)
        try:
            return fut.result(timeout=wait + 0.5)
        except TimeoutError as exc:
            fut.cancel()
            raise TransportError("snmp_cmd_timeout:session") from exc

    async def _ensure_session(self):
        from pysnmp.hlapi.v3arch.asyncio import SnmpEngine, UdpTransportTarget

        self._require_endpoint()
        if self._engine is None:
            self._engine = SnmpEngine()
            self._auth = _usm_user(self.creds)
            self._target = await UdpTransportTarget.create(
                (self.host, int(self.port)),
                timeout=max(0.5, float(self.timeout_seconds)),
                retries=max(0, int(self.retries)),
            )
        return self._engine, self._auth, self._target

    def close(self) -> None:
        with self._lock:
            engine = self._engine
            loop = self._loop
            self._engine = None
            self._auth = None
            self._target = None
            self._deadline_mono = None
            self._session_used = False
            thread = self._loop_thread
            self._loop = None
            self._loop_thread = None
        if engine is not None and loop is not None:

            async def _close_engine():
                try:
                    engine.close_dispatcher()
                except Exception:
                    pass

            try:
                fut = asyncio.run_coroutine_threadsafe(_close_engine(), loop)
                fut.result(timeout=2.0)
            except Exception:
                pass
        if loop is not None:
            try:
                loop.call_soon_threadsafe(loop.stop)
            except Exception:
                pass
            if thread is not None:
                thread.join(timeout=2.0)
            if not loop.is_running() and not loop.is_closed():
                loop.close()

    def __enter__(self) -> "RfcSnmpV3Transport":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    async def _cmd(self, kind: str, oids: list[str], *, non_repeaters: int = 0, max_repetitions: int = 20):
        from pysnmp.hlapi.v3arch.asyncio import (
            ContextData,
            ObjectIdentity,
            ObjectType,
            bulk_cmd,
            get_cmd,
            next_cmd,
        )

        if not oids or len(oids) > 64:
            raise TransportError("invalid_oid_batch")
        self._check_deadline()
        engine, auth, target = await self._ensure_session()
        # BUG-FR-036: clamp GETBULK repetitions.
        reps = max(1, min(int(self.max_bulk_repetitions), int(max_repetitions)))
        var_binds = tuple(ObjectType(ObjectIdentity(oid)) for oid in oids)
        context = ContextData()
        # BUG-FR-036: hard asyncio deadline around each PDU (pysnmp bulk can stall).
        per_cmd_timeout = max(0.5, float(self.timeout_seconds) * (1 + max(0, int(self.retries))))
        try:
            if kind == "get":
                err_ind, err_stat, err_idx, binds = await asyncio.wait_for(
                    get_cmd(engine, auth, target, context, *var_binds),
                    timeout=per_cmd_timeout,
                )
            elif kind == "next":
                err_ind, err_stat, err_idx, binds = await asyncio.wait_for(
                    next_cmd(engine, auth, target, context, *var_binds),
                    timeout=per_cmd_timeout,
                )
            elif kind == "bulk":
                err_ind, err_stat, err_idx, binds = await asyncio.wait_for(
                    bulk_cmd(
                        engine,
                        auth,
                        target,
                        context,
                        int(non_repeaters),
                        reps,
                        *var_binds,
                    ),
                    timeout=per_cmd_timeout,
                )
            else:
                raise TransportError(f"unsupported_snmp_cmd:{kind}")
        except asyncio.TimeoutError as exc:
            raise TransportError(f"snmp_cmd_timeout:{kind}") from exc
        if err_ind:
            raise TransportError(f"snmp_error:{err_ind}")
        if err_stat:
            raise TransportError(f"snmp_pdu_error:{err_stat}:index:{err_idx}")
        values: dict[str, Any] = {}
        ordered: list[dict[str, Any]] = []
        exceptions = 0
        for vb in binds or ():
            oid = _oid_to_dotted(vb[0])
            val = vb[1]
            exc_name = _is_snmp_exception_value(val)
            if exc_name:
                exceptions += 1
                ordered.append({"oid": oid, "value": None, "exception": exc_name})
                continue
            rendered = val.prettyPrint() if hasattr(val, "prettyPrint") else str(val)
            values[oid] = rendered
            ordered.append({"oid": oid, "value": rendered, "exception": None})
        # BUG-FR-039: exception-only responses are not verified live evidence.
        substantive = bool(values)
        # BUG-FR-046: first PDU after create is not a reuse; subsequent are.
        reused = bool(self._session_used)
        self._session_used = True
        return {
            "op": kind,
            "values": values,
            "varbinds": ordered,
            "exceptions": exceptions,
            "live_production_evidence": substantive,
            "authority": "none",
            "physical_writes": False,
            "protocol": "snmpv3_usm_authpriv",
            "library": "pysnmp",
            "session_reused": reused,
            "bulk_max_repetitions": reps if kind == "bulk" else None,
        }

    def get(self, oids: list[str]) -> dict[str, Any]:
        with self._lock:
            self._begin_operation()
            return self._run_coro(self._cmd("get", oids))

    def get_next(self, oids: list[str]) -> dict[str, Any]:
        with self._lock:
            self._begin_operation()
            return self._run_coro(self._cmd("next", oids))

    def get_bulk(
        self,
        oids: list[str],
        *,
        non_repeaters: int = 0,
        max_repetitions: int | None = None,
    ) -> dict[str, Any]:
        reps = self.max_bulk_repetitions if max_repetitions is None else max_repetitions
        with self._lock:
            self._begin_operation()
            return self._run_coro(
                self._cmd("bulk", oids, non_repeaters=non_repeaters, max_repetitions=reps)
            )

    def walk(self, root_oid: str, *, max_rows: int | None = None) -> list[dict[str, Any]]:
        """Bounded GETNEXT walk under root_oid (deadline + row cap; BUG-FR-036).

        Uses GETNEXT rather than GETBULK for subtree walks — pysnmp USM GETBULK
        can stall against some agents; GETBULK remains available via get_bulk()
        with an asyncio wait_for deadline.
        """
        limit = max(1, min(int(self.max_walk_rows), int(max_rows or self.max_walk_rows)))
        rows: list[dict[str, Any]] = []
        current = root_oid
        prefix = root_oid if root_oid.endswith(".") else root_oid + "."
        root_exact = root_oid.rstrip(".")
        with self._lock:
            # BUG-FR-047: one deadline window for the whole walk (not per hop).
            self._begin_operation()
            for _ in range(limit):
                self._check_deadline()
                payload = self._run_coro(self._cmd("next", [current]))
                binds = payload.get("varbinds") or []
                if not binds:
                    break
                bind = binds[0]
                oid = str(bind["oid"])
                if bind.get("exception") == "endOfMibView":
                    break
                if bind.get("exception") in ("NoSuchObject", "NoSuchInstance"):
                    # BUG-FR-039: never treat exception cells as observed values.
                    break
                if not (oid == root_exact or oid.startswith(prefix) or oid.startswith(root_exact + ".")):
                    if re.match(r"^\d+(\.\d+)*$", oid):
                        break
                    if root_exact not in oid and not oid.startswith(root_exact):
                        break
                rows.append({"oid": oid, "value": bind.get("value")})
                current = oid
        return rows

    def collect_if_mib(self) -> dict[str, Any]:
        """IF-MIB + ifXTable — MTU≠speed; speed only as Mbps (BUG-FR-028/037)."""
        columns = {
            "ifDescr": f"{OID_IF_TABLE}.2",
            "ifMtu": f"{OID_IF_TABLE}.4",
            "ifSpeed": f"{OID_IF_TABLE}.5",
            "ifOperStatus": f"{OID_IF_TABLE}.8",
            "ifInDiscards": f"{OID_IF_TABLE}.13",
            "ifInErrors": f"{OID_IF_TABLE}.14",
            "ifOutDiscards": f"{OID_IF_TABLE}.19",
            "ifOutErrors": f"{OID_IF_TABLE}.20",
            "ifName": f"{OID_IF_X_TABLE}.1",
            "ifHCInOctets": f"{OID_IF_X_TABLE}.6",
            "ifHCOutOctets": f"{OID_IF_X_TABLE}.10",
            "ifHighSpeed": f"{OID_IF_X_TABLE}.15",
        }
        by_index: dict[str, dict[str, Any]] = {}
        for field_name, column_oid in columns.items():
            for row in self.walk(column_oid):
                oid = str(row["oid"])
                idx = oid[len(column_oid) + 1 :] if oid.startswith(column_oid + ".") else oid.rsplit(".", 1)[-1]
                if not idx.isdigit():
                    continue
                entry = by_index.setdefault(idx, {"ifIndex": int(idx), "link_class": "observed"})
                entry[field_name] = row["value"]
        interfaces = []
        for idx in sorted(by_index, key=lambda x: int(x)):
            row = by_index[idx]
            speed_mbps = speed_mbps_from_if_mib(
                if_high_speed=row.get("ifHighSpeed"),
                if_speed_bps=row.get("ifSpeed"),
            )
            interfaces.append(
                {
                    "ifIndex": row["ifIndex"],
                    "name": row.get("ifName") or row.get("ifDescr"),
                    "descr": row.get("ifDescr"),
                    "mtu": row.get("ifMtu"),
                    "speed_mbps": speed_mbps,
                    "speed_unit": "Mbps",
                    "oper_status": row.get("ifOperStatus"),
                    "in_errors": row.get("ifInErrors"),
                    "out_errors": row.get("ifOutErrors"),
                    "in_discards": row.get("ifInDiscards"),
                    "out_discards": row.get("ifOutDiscards"),
                    "hc_in_octets": row.get("ifHCInOctets"),
                    "hc_out_octets": row.get("ifHCOutOctets"),
                    "link_class": "observed",
                }
            )
        return {"interfaces": interfaces, "table": "IF-MIB/ifXTable", "speed_unit": "Mbps"}

    def collect_lldp_mib(self) -> dict[str, Any]:
        """LLDP-MIB remote table projection."""
        columns = {
            "chassis_id": f"{OID_LLDP_REM_TABLE}.5",
            "port_id": f"{OID_LLDP_REM_TABLE}.7",
            "sys_name": f"{OID_LLDP_REM_TABLE}.9",
            "sys_desc": f"{OID_LLDP_REM_TABLE}.10",
        }
        by_key: dict[str, dict[str, Any]] = {}
        for field_name, column_oid in columns.items():
            for row in self.walk(column_oid):
                oid = str(row["oid"])
                suffix = oid[len(column_oid) + 1 :] if oid.startswith(column_oid + ".") else oid.rsplit(".", 3)[-3:]
                key = ".".join(suffix) if isinstance(suffix, list) else suffix
                entry = by_key.setdefault(key, {"key": key, "source": "lldp", "link_class": "observed"})
                entry[field_name] = row["value"]
        neighbors = []
        for key in sorted(by_key):
            row = by_key[key]
            neighbors.append(
                {
                    "identity": row.get("sys_name"),
                    "mac": transport_normalize_mac(row.get("chassis_id")),
                    "chassis_id": row.get("chassis_id"),
                    "port": row.get("port_id"),
                    "sys_desc": row.get("sys_desc"),
                    "source": "lldp",
                    "discovered_by": "lldp",
                    "link_class": "observed",
                }
            )
        return {"lldp": neighbors, "table": "LLDP-MIB"}


class MikrotikNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None


@dataclass
class MikrotikRestTransport:
    """Read-only MikroTik RouterOS REST — HTTPS + cert verify in production (BUG-FR-035)."""

    creds: MikrotikRestCredentials
    opener: Any = None  # urllib opener / injectable for isolated tests

    def _validate_origin(self) -> str:
        origin = (self.creds.origin or "").rstrip("/")
        parts = urlsplit(origin + "/")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise TransportError("mikrotik_origin_invalid")
        if parts.path not in ("", "/"):
            raise TransportError("mikrotik_origin_path")
        scheme = (parts.scheme or "").lower()
        if scheme == "https":
            return origin
        if scheme == "http":
            if self.creds.allow_insecure_http_test and _deployment_allows_http_test():
                return origin
            raise TransportError("mikrotik_http_forbidden_outside_isolated_tests")
        raise TransportError("mikrotik_origin_scheme")

    def _ssl_context(self) -> ssl.SSLContext | None:
        origin = self._validate_origin()
        if not origin.startswith("https://"):
            return None
        if self.creds.ca_file:
            return ssl.create_default_context(cafile=self.creds.ca_file)
        return ssl.create_default_context()

    def _request(self, path: str) -> Any:
        if path not in MIKROTIK_REST_ALLOWLIST:
            raise TransportError(f"mikrotik_path_not_enrolled:{path}")
        origin = self._validate_origin()
        url = origin + path
        token = base64.b64encode(f"{self.creds.username}:{self.creds.password}".encode()).decode()
        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Basic {token}", "Accept": "application/json"},
            method="GET",
        )
        if self.opener is not None:
            opener = self.opener
        else:
            handlers: list[Any] = [urllib.request.ProxyHandler({}), MikrotikNoRedirect()]
            ctx = self._ssl_context()
            if ctx is not None:
                handlers.append(urllib.request.HTTPSHandler(context=ctx))
            opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(req, timeout=self.creds.timeout_seconds) as resp:
                # Refuse unexpected redirects that somehow slipped through.
                if getattr(resp, "geturl", lambda: url)() != url and urlsplit(resp.geturl()).path not in {
                    path,
                    path + "/",
                }:
                    raise TransportError("mikrotik_redirect_refused")
                raw = resp.read(1_048_576)
        except urllib.error.HTTPError as exc:
            try:
                exc.close()
            except Exception:
                pass
            raise TransportError(f"mikrotik_http:{exc.code}") from exc
        except TransportError:
            raise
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
        """Collect ARP, neighbors (LLDP), bridge-host, interfaces, optical/wifi when present."""
        tables: dict[str, Any] = {
            "identity": self.identity(),
            "arp": self._request("/rest/ip/arp"),
            "neighbors": self._request("/rest/ip/neighbor"),
            "bridge_host": self._request("/rest/interface/bridge/host"),
            "interfaces": self._request("/rest/interface"),
            "ethernet": self._request("/rest/interface/ethernet"),
        }
        for optional in (
            "/rest/interface/wireless",
            "/rest/interface/wifi",
            "/rest/interface/wifiwave2",
        ):
            try:
                tables[optional.rsplit("/", 1)[-1]] = self._request(optional)
            except TransportError as exc:
                # BUG-FR-038: only soft-skip feature-absent 404. Never swallow
                # auth failures (401/403) or server errors (5xx).
                if str(exc) == "mikrotik_http:404":
                    continue
                raise
        return tables


@dataclass
class RouterOsCliTransport:
    """Wrap existing routeros_topology_dispatch / injectable CLI runner."""

    device: str
    dispatch: Callable[[dict[str, str]], dict[str, Any]]

    def fetch_kind(self, kind: str) -> dict[str, Any]:
        return self.dispatch({"_ui": "1", "device": self.device, "kind": kind})


def transport_normalize_mac(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().upper().replace("-", ":")
    # SNMP Hex-STRING often "AA BB CC DD EE FF"
    if " " in cleaned and ":" not in cleaned:
        cleaned = ":".join(cleaned.split())
    parts = cleaned.split(":")
    if len(parts) != 6:
        return None
    if not all(len(p) == 2 and all(c in "0123456789ABCDEF" for c in p) for p in parts):
        return None
    return ":".join(parts)


def reconcile_identities(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge device identity hints across collectors (MAC / sysName / IP / site)."""
    by_mac: dict[str, dict[str, Any]] = {}
    for row in observations:
        if not isinstance(row, dict):
            continue
        mac = transport_normalize_mac(row.get("mac") or row.get("mac-address") or row.get("mac_address") or row.get("chassis_id"))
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
                "last_observed_at": None,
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
        observed_at = row.get("observed_at")
        if isinstance(observed_at, (int, float)):
            prev = entry["last_observed_at"]
            if prev is None or float(observed_at) > float(prev):
                entry["last_observed_at"] = float(observed_at)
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
                "last_observed_at": entry["last_observed_at"],
            }
        )
    return out


def reconcile_sites(
    observations: list[dict[str, Any]],
    *,
    enrolled_sites: set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    """Site reconciliation — only enrolled sites are authoritative."""
    allowed = enrolled_sites or frozenset()
    found: dict[str, int] = {}
    foreign: dict[str, int] = {}
    for row in observations:
        if not isinstance(row, dict):
            continue
        site = row.get("site")
        if not isinstance(site, str) or not site:
            continue
        site_l = site.strip().lower()
        if allowed and site_l not in allowed:
            foreign[site_l] = foreign.get(site_l, 0) + 1
        else:
            found[site_l] = found.get(site_l, 0) + 1
    return {
        "sites": sorted(found),
        "counts": found,
        "foreign_sites": sorted(foreign),
        "foreign_counts": foreign,
        "authority": "none",
    }
