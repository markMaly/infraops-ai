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


def _run_async(coro):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    # Nested loop (rare in workers): run in a fresh loop on a dedicated thread.
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


class SnmpV3Transport(Protocol):
    def get(self, oids: list[str]) -> dict[str, Any]:
        ...

    def get_next(self, oids: list[str]) -> dict[str, Any]:
        ...

    def get_bulk(self, oids: list[str], *, non_repeaters: int = 0, max_repetitions: int = 20) -> dict[str, Any]:
        ...


@dataclass
class RfcSnmpV3Transport:
    """RFC 3414 USM authPriv client via pysnmp (engine discovery + replay protection)."""

    host: str
    port: int = SNMP_DEFAULT_PORT
    creds: SnmpV3Credentials = field(default_factory=lambda: SnmpV3Credentials("x", "x" * 8, "x" * 8))
    timeout_seconds: float = 3.0
    retries: int = 1

    def _require_endpoint(self) -> None:
        if not self.host or not isinstance(self.port, int) or not (1 <= self.port <= 65535):
            raise TransportError("invalid_snmp_endpoint")

    async def _cmd(self, kind: str, oids: list[str], *, non_repeaters: int = 0, max_repetitions: int = 20):
        from pysnmp.hlapi.v3arch.asyncio import (
            ContextData,
            ObjectIdentity,
            ObjectType,
            SnmpEngine,
            UdpTransportTarget,
            bulk_cmd,
            get_cmd,
            next_cmd,
        )

        if not oids or len(oids) > 64:
            raise TransportError("invalid_oid_batch")
        self._require_endpoint()
        engine = SnmpEngine()
        try:
            auth = _usm_user(self.creds)
            target = await UdpTransportTarget.create(
                (self.host, int(self.port)),
                timeout=max(0.5, float(self.timeout_seconds)),
                retries=max(0, int(self.retries)),
            )
            var_binds = tuple(ObjectType(ObjectIdentity(oid)) for oid in oids)
            context = ContextData()
            if kind == "get":
                err_ind, err_stat, err_idx, binds = await get_cmd(engine, auth, target, context, *var_binds)
            elif kind == "next":
                err_ind, err_stat, err_idx, binds = await next_cmd(engine, auth, target, context, *var_binds)
            elif kind == "bulk":
                err_ind, err_stat, err_idx, binds = await bulk_cmd(
                    engine,
                    auth,
                    target,
                    context,
                    int(non_repeaters),
                    int(max_repetitions),
                    *var_binds,
                )
            else:
                raise TransportError(f"unsupported_snmp_cmd:{kind}")
            if err_ind:
                raise TransportError(f"snmp_error:{err_ind}")
            if err_stat:
                raise TransportError(f"snmp_pdu_error:{err_stat}:index:{err_idx}")
            values: dict[str, Any] = {}
            ordered: list[dict[str, Any]] = []
            for vb in binds or ():
                oid = ".".join(str(x) for x in vb[0]) if not isinstance(vb[0], str) else str(vb[0])
                # ObjectIdentity pretty form
                try:
                    oid = str(vb[0])
                    if "::" in oid:
                        # Keep numeric when possible via getOid
                        oid = ".".join(str(x) for x in vb[0].getOid()) if hasattr(vb[0], "getOid") else oid
                except Exception:
                    oid = str(vb[0])
                try:
                    if hasattr(vb[0], "prettyPrint"):
                        # Prefer dotted OID from ObjectIdentity
                        from pyasn1.type.univ import ObjectIdentifier

                        oid_t = vb[0] if not hasattr(vb[0], "getOid") else vb[0].getOid()
                        if hasattr(oid_t, "asTuple"):
                            oid = ".".join(str(x) for x in oid_t.asTuple())
                        else:
                            oid = ".".join(str(x) for x in oid_t)
                except Exception:
                    oid = str(vb[0])
                val = vb[1]
                if hasattr(val, "prettyPrint"):
                    rendered = val.prettyPrint()
                else:
                    rendered = str(val)
                values[oid] = rendered
                ordered.append({"oid": oid, "value": rendered})
            return {
                "op": kind,
                "values": values,
                "varbinds": ordered,
                "live_production_evidence": True,
                "authority": "none",
                "physical_writes": False,
                "protocol": "snmpv3_usm_authpriv",
                "library": "pysnmp",
            }
        finally:
            try:
                engine.close_dispatcher()
            except Exception:
                pass

    def get(self, oids: list[str]) -> dict[str, Any]:
        return _run_async(self._cmd("get", oids))

    def get_next(self, oids: list[str]) -> dict[str, Any]:
        return _run_async(self._cmd("next", oids))

    def get_bulk(
        self,
        oids: list[str],
        *,
        non_repeaters: int = 0,
        max_repetitions: int = 20,
    ) -> dict[str, Any]:
        return _run_async(
            self._cmd("bulk", oids, non_repeaters=non_repeaters, max_repetitions=max_repetitions)
        )

    def walk(self, root_oid: str, *, max_rows: int = 256) -> list[dict[str, Any]]:
        """GETNEXT walk under root_oid (inclusive subtree)."""
        rows: list[dict[str, Any]] = []
        current = root_oid
        prefix = root_oid if root_oid.endswith(".") else root_oid + "."
        root_exact = root_oid.rstrip(".")
        for _ in range(max(1, int(max_rows))):
            payload = self.get_next([current])
            binds = payload.get("varbinds") or []
            if not binds:
                break
            oid = str(binds[0]["oid"])
            numeric = oid
            if not (numeric == root_exact or numeric.startswith(prefix) or numeric.startswith(root_exact + ".")):
                # Also accept MIB-name forms by checking value presence only when numeric.
                if not re.match(r"^\d+(\.\d+)*$", numeric):
                    # Fall through — may be pretty-printed; stop if not under tree by string.
                    if root_exact not in numeric and not numeric.startswith(root_exact):
                        break
                else:
                    break
            rows.append({"oid": oid, "value": binds[0]["value"]})
            current = oid
        return rows

    def collect_if_mib(self) -> dict[str, Any]:
        """IF-MIB + ifXTable projection — MTU and speed kept distinct (BUG-FR-028)."""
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
            for row in self.walk(column_oid, max_rows=512):
                oid = str(row["oid"])
                if not oid.startswith(column_oid + "."):
                    # pretty OID forms — try trailing index
                    idx = oid.rsplit(".", 1)[-1]
                else:
                    idx = oid[len(column_oid) + 1 :]
                if not idx.isdigit():
                    continue
                entry = by_index.setdefault(idx, {"ifIndex": int(idx), "link_class": "observed"})
                entry[field_name] = row["value"]
        interfaces = []
        for idx in sorted(by_index, key=lambda x: int(x)):
            row = by_index[idx]
            # Never alias MTU into speed fields.
            speed = row.get("ifHighSpeed") or row.get("ifSpeed")
            interfaces.append(
                {
                    "ifIndex": row["ifIndex"],
                    "name": row.get("ifName") or row.get("ifDescr"),
                    "descr": row.get("ifDescr"),
                    "mtu": row.get("ifMtu"),
                    "speed": speed,
                    "speed_bps": row.get("ifSpeed"),
                    "high_speed_mbps": row.get("ifHighSpeed"),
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
        return {"interfaces": interfaces, "table": "IF-MIB/ifXTable"}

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
            for row in self.walk(column_oid, max_rows=512):
                oid = str(row["oid"])
                suffix = oid[len(column_oid) + 1 :] if oid.startswith(column_oid + ".") else oid.rsplit(".", 3)[-3:]
                if isinstance(suffix, list):
                    key = ".".join(suffix)
                else:
                    key = suffix
                entry = by_key.setdefault(key, {"key": key, "source": "lldp", "link_class": "observed"})
                entry[field_name] = row["value"]
        neighbors = []
        for key in sorted(by_key):
            row = by_key[key]
            neighbors.append(
                {
                    "identity": row.get("sys_name"),
                    "mac": normalize_mac(row.get("chassis_id")),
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
                if str(exc).startswith("mikrotik_http:404") or str(exc).startswith("mikrotik_http:400"):
                    continue
                # Path enrolled but device lacks feature — skip soft failures only for 404/400.
                if "mikrotik_http:" in str(exc):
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


def normalize_mac(value: str | None) -> str | None:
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
        mac = normalize_mac(row.get("mac") or row.get("mac-address") or row.get("mac_address") or row.get("chassis_id"))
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
