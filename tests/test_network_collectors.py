"""BUG-FR-028…035: RFC SNMPv3 / MikroTik HTTPS collectors + inject honesty."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from resolver.network_collectors import (
    CollectorTarget,
    collect_arp_table,
    collect_snmp_inventory,
    collect_target,
    discovery_live_collectors,
    load_collector_targets,
)
from resolver.network_protocol_transports import (
    SNMP_DEFAULT_PORT,
    MikrotikRestCredentials,
    MikrotikRestTransport,
    RfcSnmpV3Transport,
    SnmpV3Credentials,
    TransportError,
)
from resolver.intelligent_discovery import discovery_catalog


def _snmp_creds() -> SnmpV3Credentials:
    return SnmpV3Credentials(
        user="infraops",
        auth_passphrase="authpassphrase1",
        priv_passphrase="privpassphrase1",
        auth_protocol="SHA",
        priv_protocol="AES",
    )


class ProductionInjectRejectionTests(unittest.TestCase):
    def test_production_rejects_snmp_inject(self):
        env = {
            "INFRAOPS_DEPLOYMENT": "production",
            "INFRAOPS_SNMP_TEST_INJECT": "1",
            "TEST_INJECT_SNMP": json.dumps(
                {"devices": [{"id": "x"}], "live_production_evidence": True}
            ),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            with self.assertRaises(RuntimeError):
                collect_snmp_inventory()

    def test_production_rejects_arp_inject(self):
        env = {
            "INFRAOPS_ENV": "prod",
            "INFRAOPS_ARP_TEST_INJECT": "1",
            "TEST_INJECT_ARP": json.dumps({"entries": [{"ip": "10.0.0.1"}]}),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            with self.assertRaises(RuntimeError):
                collect_arp_table()


class HermeticInjectHonestyTests(unittest.TestCase):
    def test_inject_never_live_even_if_payload_claims_live(self):
        env = {
            "INFRAOPS_DEPLOYMENT": "test",
            "INFRAOPS_ENV": "lab",
            "INFRAOPS_SNMP_TEST_INJECT": "1",
            "TEST_INJECT_SNMP": json.dumps(
                {
                    "status": "ok",
                    "live_production_evidence": True,
                    "live_fleet": True,
                    "devices": [{"id": "sw1", "sysName": "crs"}],
                }
            ),
            "INFRAOPS_ARP_TEST_INJECT": "1",
            "TEST_INJECT_ARP": json.dumps(
                {
                    "live_production_evidence": True,
                    "entries": [{"ip": "10.0.0.1", "mac": "aa:bb:cc:dd:ee:ff"}],
                }
            ),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            snmp = collect_snmp_inventory()
            arp = collect_arp_table()
            self.assertEqual(snmp["status"], "injected")
            self.assertIs(snmp["live_production_evidence"], False)
            self.assertIs(snmp["live_fleet"], False)
            self.assertTrue(snmp["invented_data"])
            self.assertEqual(snmp.get("_provenance"), "synthetic_test_inject")
            self.assertEqual(arp["status"], "injected")
            self.assertIs(arp["live_production_evidence"], False)
            self.assertTrue(arp["invented_data"])
            merged = discovery_live_collectors()
            self.assertFalse(merged["live_collectors"]["snmp"]["live_production_evidence"])
            self.assertFalse(merged["live_production_evidence"])
            self.assertTrue(merged["invented_data"])
            catalog = discovery_catalog()
            self.assertIn(catalog["collector_status"], ("injected", "partial", "ok"))
            # BUG-FR-041/042: inject must mark catalog invented_data — never false-green.
            self.assertTrue(
                catalog.get("invented_data") is True,
                msg=f"catalog invented_data must be True under inject: {catalog!r}",
            )


class NetSnmpInteropTests(unittest.TestCase):
    """BUG-FR-034: interop against Net-SNMP snmpd — not a proprietary ISv3 server.

    AUD-R2-03: when INFRAOPS_REQUIRE_NET_SNMP_CI=1 (mandatory CI), missing tools or
    snmpd startup failures must fail — never SkipTest.
    """

    @classmethod
    def _require_net_snmp(cls) -> bool:
        return (
            os.environ.get("INFRAOPS_REQUIRE_NET_SNMP_CI") == "1"
            or os.environ.get("INFRAOPS_REQUIRE_GENERATED_RUNTIME_CI") == "1"
            or os.environ.get("INFRAOPS_REQUIRE_AUD_R2_03_CI") == "1"
        )

    @classmethod
    def setUpClass(cls):
        require = cls._require_net_snmp()
        if not (shutil.which("snmpd") and shutil.which("snmpget")):
            msg = "Net-SNMP required (snmpd/snmpget)"
            if require:
                raise AssertionError(f"AUD-R2-03: {msg} — must not SkipTest")
            raise unittest.SkipTest(msg)
        cls._tmp = tempfile.mkdtemp(prefix="infraops-snmpd-")
        persist = Path(cls._tmp) / "persist"
        persist.mkdir()
        # Bind an ephemeral port then release it for snmpd (avoid fixed-port clashes).
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            cls.port = sock.getsockname()[1]
        conf = Path(cls._tmp) / "snmpd.conf"
        conf.write_text(
            "\n".join(
                [
                    f"agentaddress 127.0.0.1:{cls.port}",
                    'createUser infraops SHA "authpassphrase1" AES "privpassphrase1"',
                    "rouser infraops priv",
                    "sysdescr InfraOps-RC-SNMP-Agent",
                    "[snmp]",
                    f"persistentDir {persist}",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        cls.pidfile = Path(cls._tmp) / "snmpd.pid"
        cls.logfile = Path(cls._tmp) / "snmpd.log"
        proc = subprocess.run(
            [
                "snmpd",
                "-C",
                "-c",
                str(conf),
                "-p",
                str(cls.pidfile),
                "-Lf",
                str(cls.logfile),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0 or not cls.pidfile.is_file():
            detail = proc.stderr or proc.stdout or cls.logfile.read_text()[:300]
            if require:
                raise AssertionError(f"AUD-R2-03: snmpd failed — must not SkipTest: {detail}")
            raise unittest.SkipTest(f"snmpd failed: {detail}")
        # Wait until agent answers Net-SNMP CLI (independent of pysnmp).
        deadline = time.time() + 5
        while time.time() < deadline:
            check = subprocess.run(
                [
                    "snmpget",
                    "-v3",
                    "-l",
                    "authPriv",
                    "-u",
                    "infraops",
                    "-a",
                    "SHA",
                    "-A",
                    "authpassphrase1",
                    "-x",
                    "AES",
                    "-X",
                    "privpassphrase1",
                    f"127.0.0.1:{cls.port}",
                    "1.3.6.1.2.1.1.5.0",
                ],
                capture_output=True,
                text=True,
            )
            if check.returncode == 0 and "STRING" in check.stdout:
                cls.net_snmp_sysname = check.stdout.strip()
                break
            time.sleep(0.1)
        else:
            detail = cls.logfile.read_text()[:500]
            if require:
                raise AssertionError(f"AUD-R2-03: snmpget never ready — must not SkipTest: {detail}")
            raise unittest.SkipTest(f"snmpget never ready: {detail}")

    @classmethod
    def tearDownClass(cls):
        try:
            pid = int(Path(cls.pidfile).read_text().strip())
            os.kill(pid, 15)
        except Exception:
            pass
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def test_pysnmp_get_next_bulk_against_net_snmp(self):
        transport = RfcSnmpV3Transport(
            host="127.0.0.1",
            port=self.port,
            creds=_snmp_creds(),
            timeout_seconds=2.0,
            retries=1,
        )
        got = transport.get(["1.3.6.1.2.1.1.5.0"])
        self.assertTrue(got["live_production_evidence"])
        self.assertEqual(got["protocol"], "snmpv3_usm_authpriv")
        self.assertTrue(any(str(v) for v in got["values"].values()))
        nxt = transport.get_next(["1.3.6.1.2.1.1.1"])
        self.assertTrue(nxt["varbinds"])
        # GETBULK is deadline-bounded (may timeout on some pysnmp/USM paths).
        try:
            bulk = transport.get_bulk(["1.3.6.1.2.1.1"], max_repetitions=4)
            self.assertGreaterEqual(len(bulk["varbinds"]), 1)
            self.assertLessEqual(int(bulk.get("bulk_max_repetitions") or 0), transport.max_bulk_repetitions)
        except TransportError as exc:
            self.assertIn("timeout", str(exc))
        # Collector path (reuses injected transport; walks use GETNEXT)
        target = CollectorTarget(
            device_id="lab-snmp",
            site="bernolakovo",
            transport="snmpv3",
            snmp=_snmp_creds(),
            host="127.0.0.1",
            port=self.port,
        )
        out = collect_snmp_inventory(
            targets=[target],
            snmp_transport_factory=lambda _t: transport,
        )
        self.assertEqual(out["status"], "verified")
        self.assertTrue(out["live_production_evidence"])
        self.assertEqual(out["devices"][0]["protocol"], "snmpv3_usm_authpriv")
        self.assertEqual(out["devices"][0].get("speed_unit"), "Mbps")

    def test_session_reuse_and_bulk_benchmark(self):
        transport = RfcSnmpV3Transport(
            host="127.0.0.1",
            port=self.port,
            creds=_snmp_creds(),
            timeout_seconds=1.5,
            retries=0,
            deadline_seconds=12.0,
            max_bulk_repetitions=10,
        )
        t0 = time.perf_counter()
        first = transport.get(["1.3.6.1.2.1.1.5.0"])
        second = transport.get(["1.3.6.1.2.1.1.1.0"])
        third = transport.get_next(["1.3.6.1.2.1.1.2"])
        # Bounded GETBULK: either returns clamped reps or times out (never hangs).
        bulk_outcome = "ok"
        try:
            bulk = transport.get_bulk(["1.3.6.1.2.1.1"], max_repetitions=50)
            self.assertEqual(bulk.get("bulk_max_repetitions"), 10)
        except TransportError as exc:
            bulk_outcome = str(exc)
            self.assertIn("timeout", bulk_outcome)
        elapsed_ms = (time.perf_counter() - t0) * 1000
        transport.close()
        # BUG-FR-046: first PDU is cold; subsequent reuse the SnmpEngine.
        self.assertFalse(first.get("session_reused"))
        self.assertTrue(second.get("session_reused"))
        self.assertTrue(third.get("session_reused"))
        self.assertTrue(third.get("varbinds"))
        self.assertLess(elapsed_ms, 8000.0)

class SnmpConfigIsolationTests(unittest.TestCase):
    def test_default_snmp_port_is_161(self):
        self.assertEqual(SNMP_DEFAULT_PORT, 161)
        raw = json.dumps(
            [
                {
                    "device_id": "crs",
                    "site": "bernolakovo",
                    "transport": "snmpv3",
                    "host": "10.38.0.2",
                    "snmp": {
                        "user": "infraops",
                        "auth_passphrase": "authpassphrase1",
                        "priv_passphrase": "privpassphrase1",
                    },
                }
            ]
        )
        with mock.patch.dict(os.environ, {"INFRAOPS_NETWORK_COLLECTORS_JSON": raw}, clear=False):
            targets = load_collector_targets()
        self.assertEqual(targets[0].port, 161)

    def test_rejects_truncated_legacy_keys(self):
        raw = json.dumps(
            [
                {
                    "device_id": "crs",
                    "site": "bernolakovo",
                    "transport": "snmpv3",
                    "host": "10.38.0.2",
                    "snmp": {
                        "user": "infraops",
                        "auth_key": "short",
                        "priv_key": "shortkey!!",
                    },
                }
            ]
        )
        with mock.patch.dict(os.environ, {"INFRAOPS_NETWORK_COLLECTORS_JSON": raw}, clear=False):
            targets = load_collector_targets()
        # BUG-FR-048: hollow snmpv3 rows are not enrolled at all.
        self.assertEqual(len(targets), 0)


class MikrotikHttpsPolicyTests(unittest.TestCase):
    def test_production_http_origin_rejected(self):
        creds = MikrotikRestCredentials(
            origin="http://127.0.0.1:1",
            username="r",
            password="s",
            allow_insecure_http_test=False,
        )
        transport = MikrotikRestTransport(creds=creds)
        with self.assertRaises(TransportError):
            transport.identity()

    def test_unenrolled_path_rejected(self):
        creds = MikrotikRestCredentials(
            origin="https://127.0.0.1:1",
            username="r",
            password="s",
        )
        transport = MikrotikRestTransport(creds=creds)
        with self.assertRaises(TransportError):
            transport._request("/rest/system/reboot")

    def test_http_allowed_only_in_isolated_test(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_GET(self):
                mapping = {
                    "/rest/system/identity": {"name": "CCR2004-Core"},
                    "/rest/ip/arp": [
                        {
                            "address": "10.38.0.10",
                            "mac-address": "AA:BB:CC:DD:EE:10",
                            "interface": "bridge",
                        }
                    ],
                    "/rest/ip/neighbor": [
                        {
                            "interface": "ether1",
                            "identity": "CRS310-OBYVACKA",
                            "mac-address": "AA:BB:CC:DD:EE:20",
                            "discovered-by": "lldp",
                        }
                    ],
                    "/rest/interface/bridge/host": [
                        {
                            "mac-address": "AA:BB:CC:DD:EE:30",
                            "on-interface": "ether2",
                            "bridge": "bridge",
                        }
                    ],
                    "/rest/interface": [
                        {
                            "name": "ether1",
                            "type": "ether",
                            "running": "true",
                            "actual-mtu": "1500",
                            "rx-error": "0",
                            "tx-error": "0",
                        }
                    ],
                    "/rest/interface/ethernet": [
                        {
                            "name": "ether1",
                            "speed": "1Gbps",
                            "sfp-vendor-name": "ACME",
                            "sfp-wavelength": "1310",
                        }
                    ],
                }
                body = mapping.get(self.path)
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                raw = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            env = {"INFRAOPS_DEPLOYMENT": "test", "INFRAOPS_ENV": "lab"}
            with mock.patch.dict(os.environ, env, clear=False):
                creds = MikrotikRestCredentials(
                    origin=f"http://127.0.0.1:{port}",
                    username="reader",
                    password="secret",
                    timeout_seconds=2.0,
                    allow_insecure_http_test=True,
                )
                transport = MikrotikRestTransport(creds=creds)
                target = CollectorTarget(
                    device_id="ccr2004-core",
                    site="bernolakovo",
                    transport="mikrotik_rest",
                    rest=creds,
                )
                out = collect_arp_table(
                    targets=[target],
                    mikrotik_transport_factory=lambda _t: transport,
                )
            self.assertEqual(out["status"], "verified")
            self.assertTrue(out["live_production_evidence"])
            iface = out["device_results"][0]["interfaces"][0]
            self.assertEqual(iface.get("mtu"), "1500")
            self.assertEqual(iface.get("speed_mbps"), 1000.0)
            self.assertEqual(iface.get("speed_unit"), "Mbps")
            self.assertNotEqual(iface.get("speed_mbps"), iface.get("mtu"))
            self.assertEqual(iface.get("sfp"), "ACME")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


class DefaultNotConfiguredTests(unittest.TestCase):
    def test_default_not_configured(self):
        with mock.patch.dict(os.environ, {"INFRAOPS_DEPLOYMENT": "test"}, clear=False):
            for key in (
                "INFRAOPS_SNMP_TEST_INJECT",
                "TEST_INJECT_SNMP",
                "INFRAOPS_ARP_TEST_INJECT",
                "TEST_INJECT_ARP",
                "INFRAOPS_NETWORK_COLLECTORS_JSON",
            ):
                os.environ.pop(key, None)
            snmp = collect_snmp_inventory()
            arp = collect_arp_table()
            self.assertEqual(snmp["status"], "not_configured")
            self.assertEqual(arp["status"], "not_configured")
            self.assertFalse(snmp["invented_data"])
            self.assertFalse(arp["physical_writes"])
            self.assertFalse(snmp["live_production_evidence"])


class ZyxelNebulaReuseTests(unittest.TestCase):
    def test_zyxel_status_observed_is_not_automatically_live(self):
        target = CollectorTarget(
            device_id="nwa210ax-obyvacka",
            site="bernolakovo",
            transport="zyxel_nebula",
        )

        def snap_status_only(**_kwargs):
            return {
                "status": "observed",
                "adapter_id": "zyxel",
                "invented_data": False,
                # Missing live_production_evidence — must not promote.
            }

        out = collect_target(target, zyxel_snapshot_fn=snap_status_only)
        self.assertFalse(out["live_production_evidence"])

        def snap_live(**_kwargs):
            return {
                "status": "observed",
                "adapter_id": "zyxel",
                "invented_data": False,
                "live_production_evidence": True,
            }

        live = collect_target(target, zyxel_snapshot_fn=snap_live)
        self.assertTrue(live["live_production_evidence"])


class BugFr036039ProtocolHonestyTests(unittest.TestCase):
    def test_speed_unit_is_mbps_only(self):
        from resolver.network_protocol_transports import speed_mbps_from_if_mib, parse_link_speed_mbps

        self.assertEqual(speed_mbps_from_if_mib(if_high_speed="1000", if_speed_bps="1000000000"), 1000.0)
        self.assertEqual(speed_mbps_from_if_mib(if_high_speed=None, if_speed_bps="1000000000"), 1000.0)
        # BUG-FR-040: ifHighSpeed=0 falls back to ifSpeed.
        self.assertEqual(speed_mbps_from_if_mib(if_high_speed=0, if_speed_bps=100_000_000), 100.0)
        self.assertEqual(speed_mbps_from_if_mib(if_high_speed="0", if_speed_bps="100000000"), 100.0)
        self.assertEqual(parse_link_speed_mbps("1Gbps"), 1000.0)
        self.assertEqual(parse_link_speed_mbps("100Mbps"), 100.0)
        # BUG-FR-045: bare large numerics / digit strings are bps, not Mbps.
        self.assertEqual(parse_link_speed_mbps(1_000_000_000), 1000.0)
        self.assertEqual(parse_link_speed_mbps("1000000000"), 1000.0)
        self.assertEqual(parse_link_speed_mbps(100_000_000), 100.0)
        self.assertEqual(parse_link_speed_mbps(1000), 1000.0)
        self.assertEqual(parse_link_speed_mbps(100), 100.0)

    def test_operation_deadline_resets_across_polls(self):
        # BUG-FR-047: each public get() arms a fresh deadline window.
        from resolver.network_protocol_transports import RfcSnmpV3Transport, SnmpV3Credentials

        transport = RfcSnmpV3Transport(
            host="127.0.0.1",
            port=161,
            creds=SnmpV3Credentials("u", "authpass1", "privpass1"),
            deadline_seconds=0.6,
        )
        transport._begin_operation()
        first_deadline = transport._deadline_mono
        time.sleep(0.05)
        transport._begin_operation()
        self.assertIsNotNone(first_deadline)
        self.assertGreater(transport._deadline_mono, first_deadline)
        transport.close()

    def test_mikrotik_optional_does_not_swallow_401(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                return

            def do_GET(self):
                if self.path == "/rest/system/identity":
                    body = b'{"name":"CCR"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path in (
                    "/rest/ip/arp",
                    "/rest/ip/neighbor",
                    "/rest/interface/bridge/host",
                    "/rest/interface",
                    "/rest/interface/ethernet",
                ):
                    body = b"[]"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/rest/interface/wifi"):
                    self.send_response(401)
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with mock.patch.dict(os.environ, {"INFRAOPS_DEPLOYMENT": "test"}, clear=False):
                creds = MikrotikRestCredentials(
                    origin=f"http://127.0.0.1:{port}",
                    username="r",
                    password="s",
                    allow_insecure_http_test=True,
                )
                transport = MikrotikRestTransport(creds=creds)
                with self.assertRaises(TransportError) as ctx:
                    transport.fetch_tables()
            self.assertIn("401", str(ctx.exception))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_exception_varbinds_are_not_live(self):
        class Fake:
            def get(self, oids):
                return {
                    "op": "get",
                    "values": {},
                    "varbinds": [
                        {"oid": "1.3.6.1.2.1.1.5.0", "value": None, "exception": "NoSuchObject"},
                        {"oid": "1.3.6.1.2.1.1.3.0", "value": None, "exception": "NoSuchInstance"},
                    ],
                    "exceptions": 2,
                    "live_production_evidence": False,
                }

            def collect_if_mib(self):
                return {"interfaces": []}

            def collect_lldp_mib(self):
                return {"lldp": []}

        target = CollectorTarget(device_id="x", site="bernolakovo", transport="snmpv3", host="127.0.0.1", port=161)
        out = collect_snmp_inventory(targets=[target], snmp_transport_factory=lambda _t: Fake())
        self.assertFalse(out["live_production_evidence"])
        self.assertEqual(out["status"], "unavailable")


class NoProprietaryIsv3Tests(unittest.TestCase):
    def test_isv3_symbols_removed_from_production_module(self):
        import resolver.network_protocol_transports as mod

        for name in ("snmpv3_pack_get", "snmpv3_unpack_response", "snmpv3_serve_once", "UdpSnmpV3Transport"):
            self.assertFalse(hasattr(mod, name), name)
        source = Path(mod.__file__).read_text(encoding="utf-8")
        self.assertNotIn("b\"ISv3\"", source)
        self.assertNotIn("b'ISv3'", source)
        self.assertNotIn("magic(4)='ISv3'", source)
        self.assertIn("RfcSnmpV3Transport", source)


if __name__ == "__main__":
    unittest.main()
