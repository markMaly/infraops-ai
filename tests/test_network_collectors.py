"""RC-01/RC-02: real protocol collectors + production inject rejection."""
from __future__ import annotations

import json
import os
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from resolver.network_collectors import (
    CollectorTarget,
    collect_arp_table,
    collect_snmp_inventory,
    collect_target,
    discovery_live_collectors,
)
from resolver.network_protocol_transports import (
    MikrotikRestCredentials,
    MikrotikRestTransport,
    SnmpV3Credentials,
    UdpSnmpV3Transport,
    snmpv3_serve_once,
)
from resolver.intelligent_discovery import discovery_catalog


def _creds() -> SnmpV3Credentials:
    return SnmpV3Credentials(
        user="infraops",
        auth_key=b"a" * 32,
        priv_key=b"b" * 32,
    )


class ProductionInjectRejectionTests(unittest.TestCase):
    def test_production_rejects_snmp_inject(self):
        env = {
            "INFRAOPS_DEPLOYMENT": "production",
            "INFRAOPS_SNMP_TEST_INJECT": "1",
            "TEST_INJECT_SNMP": json.dumps({"devices": [{"id": "x"}]}),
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


class HermeticInjectTests(unittest.TestCase):
    def test_inject_not_live_evidence(self):
        env = {
            "INFRAOPS_DEPLOYMENT": "test",
            "INFRAOPS_ENV": "lab",
            "INFRAOPS_SNMP_TEST_INJECT": "1",
            "TEST_INJECT_SNMP": json.dumps(
                {"status": "ok", "devices": [{"id": "sw1", "sysName": "crs"}]}
            ),
            "INFRAOPS_ARP_TEST_INJECT": "1",
            "TEST_INJECT_ARP": json.dumps(
                {"status": "ok", "entries": [{"ip": "10.0.0.1", "mac": "aa:bb:cc:dd:ee:ff"}]}
            ),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            snmp = collect_snmp_inventory()
            arp = collect_arp_table()
            self.assertEqual(snmp["status"], "injected")
            self.assertIs(snmp["live_production_evidence"], False)
            self.assertEqual(snmp.get("_provenance"), "synthetic_test_inject")
            self.assertEqual(arp["status"], "injected")
            self.assertIs(arp["live_production_evidence"], False)
            merged = discovery_live_collectors()
            self.assertFalse(merged["live_collectors"]["snmp"]["live_production_evidence"])
            catalog = discovery_catalog()
            self.assertIn(catalog["collector_status"], ("injected", "partial", "ok"))


class SnmpV3IsolatedServerTests(unittest.TestCase):
    def test_udp_snmpv3_get_against_isolated_server(self):
        creds = _creds()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        oid_map = {
            "1.3.6.1.2.1.1.5.0": "CRS310-SERVEROVNA",
            "interfaces": [
                {
                    "name": "ether1",
                    "speed": 1000000000,
                    "oper_status": 1,
                    "in_errors": 0,
                    "out_errors": 0,
                    "in_discards": 0,
                    "out_discards": 0,
                }
            ],
            "lldp": [{"identity": "CCR2004-Core", "mac": "AA:BB:CC:DD:EE:01", "port": "ether1"}],
            "sysName": "CRS310-SERVEROVNA",
        }

        def serve():
            sock.settimeout(3.0)
            snmpv3_serve_once(sock, creds=creds, oid_map=oid_map)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        transport = UdpSnmpV3Transport(host="127.0.0.1", port=port, creds=creds, timeout_seconds=2.0)
        target = CollectorTarget(
            device_id="crs310-serverovna",
            site="bernolakovo",
            transport="snmpv3",
            snmp=creds,
            host="127.0.0.1",
            port=port,
        )
        out = collect_snmp_inventory(
            targets=[target],
            snmp_transport_factory=lambda _t: transport,
        )
        thread.join(timeout=3)
        sock.close()
        self.assertEqual(out["status"], "verified")
        self.assertTrue(out["live_production_evidence"])
        self.assertEqual(out["devices"][0]["sysName"], "CRS310-SERVEROVNA")
        self.assertTrue(out["devices"][0]["lldp_neighbors"])


class MikrotikRestIsolatedServerTests(unittest.TestCase):
    def test_rest_arp_lldp_bridge_against_http_server(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_GET(self):
                auth = self.headers.get("Authorization") or ""
                if not auth.startswith("Basic "):
                    self.send_response(401)
                    self.end_headers()
                    return
                mapping = {
                    "/rest/system/identity": {"name": "CCR2004-Core"},
                    "/rest/ip/arp": [
                        {"address": "10.38.0.10", "mac-address": "AA:BB:CC:DD:EE:10", "interface": "bridge"}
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
                        {"mac-address": "AA:BB:CC:DD:EE:30", "on-interface": "ether2", "bridge": "bridge"}
                    ],
                    "/rest/interface": [
                        {"name": "ether1", "type": "ether", "running": "true", "rx-error": "0", "tx-error": "0"}
                    ],
                    "/rest/interface/ethernet": [
                        {"name": "ether1", "speed": "1Gbps", "sfp-vendor-name": None}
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
            creds = MikrotikRestCredentials(
                origin=f"http://127.0.0.1:{port}",
                username="reader",
                password="secret",
                timeout_seconds=2.0,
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
            self.assertEqual(out["entries"][0]["ip"], "10.38.0.10")
            self.assertTrue(any(o.get("source") == "lldp" for o in out["observations"]))
            self.assertTrue(out["identities"])
            self.assertIn("bernolakovo", out["sites"])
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
    def test_zyxel_injectable_snapshot(self):
        target = CollectorTarget(
            device_id="nwa210ax-obyvacka",
            site="bernolakovo",
            transport="zyxel_nebula",
        )

        def snap(**_kwargs):
            return {
                "status": "observed",
                "adapter_id": "zyxel",
                "invented_data": False,
                "live_production_evidence": True,
                "sites": [{"site_id": "bernolakovo", "aps": 1}],
            }

        out = collect_target(target, zyxel_snapshot_fn=snap)
        self.assertEqual(out["collector"], "zyxel_nebula")
        self.assertEqual(out["status"], "verified")
        self.assertTrue(out["live_production_evidence"])
        self.assertFalse(out["physical_writes"])


if __name__ == "__main__":
    unittest.main()
