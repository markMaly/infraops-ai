"""Phase XXIII: coverage for acceptance + DNS transport + readiness extensions."""
from __future__ import annotations

from contextlib import closing
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver import runtime_acceptance as p23
from resolver import dns_transport as dns_tx
from resolver import readiness_observability as ready
from resolver.adapter_priority import adapter_priority_snapshot


class Phase23CoverageTests(unittest.TestCase):
    def test_hash_and_registry_guards(self):
        self.assertEqual(len(p23.hash_generated_artifact("x")), 64)
        self.assertTrue(p23.production_registries_empty())
        p23.assert_production_registries_empty()
        with self.assertRaises(ValueError):
            dns_tx.dns_direct_query_port(
                address="127.0.0.1",
                name="x.test.",
                expected_a="1.2.3.4",
                transport="sctp",
                port=53,
            )

    def test_acceptance_database_connections_close_on_all_paths(self):
        import sqlite3

        real_connect = sqlite3.connect
        connections = []

        def tracked_connect(*args, **kwargs):
            connection = real_connect(*args, **kwargs)
            connections.append(connection)
            return connection

        with tempfile.TemporaryDirectory() as folder:
            with patch("resolver.application.acceptance.software_acceptance.sqlite3.connect", side_effect=tracked_connect):
                journal = p23.MutationJournal(Path(folder) / "journal.sqlite")
                self.assertTrue(journal.begin("dispatch")["allowed"])
                self.assertFalse(journal.begin("dispatch")["allowed"])
                journal.complete("dispatch", "applied")
                self.assertEqual(journal.count(), 1)
                database = Path(folder) / "memory.sqlite"
                self.assertFalse(p23.incident_memory_reuse_decision(database=database, fingerprint="fp", preferred_runbook="a")["reuse"])
                p23.record_incident_memory(database=database, memory_id="m", incident="i", fingerprint="fp", runbook="a", evidence={})
                self.assertFalse(p23.incident_memory_reuse_decision(database=database, fingerprint="fp", preferred_runbook="b")["reuse"])
                self.assertTrue(p23.incident_memory_reuse_decision(database=database, fingerprint="fp", preferred_runbook="a")["reuse"])
            self.assertEqual(len(connections), 9)
            for connection in connections:
                with self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")

    def test_isolated_dns_binds_tcp_and_udp_same_port(self):
        import socket

        held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        self.addCleanup(held.close)
        held_port = held.getsockname()[1]
        with dns_tx.IsolatedDnsResponder(name="bind.phase23.test.", answer="10.1.2.4") as responder:
            self.assertIsNotNone(responder.port)
            self.assertNotEqual(responder.port, held_port)
            self.assertTrue(
                dns_tx.dns_direct_query_port(
                    address=responder.host,
                    name="bind.phase23.test",
                    expected_a="10.1.2.4",
                    transport="udp",
                    port=int(responder.port),
                )
            )
            self.assertTrue(
                dns_tx.dns_direct_query_port(
                    address=responder.host,
                    name="bind.phase23.test",
                    expected_a="10.1.2.4",
                    transport="tcp",
                    port=int(responder.port),
                )
            )

    def test_isolated_dns_bind_retries_under_port_contention(self):
        """AUD-007 flake: UDP ephemeral then TCP same-port can race EADDRINUSE."""
        import errno
        import socket

        holders: list[socket.socket] = []
        try:
            # Occupy a batch of TCP ports that ephemeral UDP is likely to hit.
            for _ in range(64):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.bind(("127.0.0.1", 0))
                except OSError:
                    s.close()
                    continue
                s.listen(1)
                holders.append(s)
            responders = []
            try:
                for i in range(8):
                    r = dns_tx.IsolatedDnsResponder(
                        name=f"contend{i}.phase23.test.", answer=f"10.23.0.{i + 1}"
                    )
                    r.start()
                    responders.append(r)
                    self.assertIsNotNone(r.port)
                    self.assertTrue(
                        dns_tx.dns_direct_query_port(
                            address=r.host,
                            name=f"contend{i}.phase23.test.",
                            expected_a=f"10.23.0.{i + 1}",
                            transport="udp",
                            port=int(r.port),
                        )
                    )
                    self.assertTrue(
                        dns_tx.dns_direct_query_port(
                            address=r.host,
                            name=f"contend{i}.phase23.test.",
                            expected_a=f"10.23.0.{i + 1}",
                            transport="tcp",
                            port=int(r.port),
                        )
                    )
            finally:
                for r in responders:
                    r.stop()
        finally:
            for s in holders:
                try:
                    s.close()
                except OSError as exc:
                    if exc.errno not in (errno.EBADF,):
                        pass

    def test_dns_nxdomain_and_non_a_queries(self):
        import dns.message
        import dns.query
        import dns.rdatatype

        with dns_tx.IsolatedDnsResponder(name="only.phase23.test", answer="10.1.2.3") as responder:
            # name without trailing dot is normalized by responder
            self.assertEqual(responder.name, "only.phase23.test.")
            miss = dns.message.make_query("other.phase23.test.", dns.rdatatype.A)
            miss_resp = dns.query.udp(miss, responder.host, port=responder.port, timeout=2)
            self.assertEqual(miss_resp.rcode(), 3)  # NXDOMAIN
            aaaa = dns.message.make_query("only.phase23.test.", dns.rdatatype.AAAA)
            aaaa_resp = dns.query.udp(aaaa, responder.host, port=responder.port, timeout=2)
            self.assertEqual(aaaa_resp.rcode(), 0)
            self.assertEqual(list(aaaa_resp.answer), [])
            # TCP path for the positive canary (port-bound)
            self.assertTrue(
                dns_tx.dns_direct_query_port(
                    address=responder.host,
                    name="only.phase23.test",
                    expected_a="10.1.2.3",
                    transport="tcp",
                    port=int(responder.port),
                )
            )

    def test_bind_rejects_identical_artifacts(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            enroll = base / "e.sqlite"
            enroll.touch()
            os.chmod(enroll, 0o600)
            out = p23.bind_enrollment_to_generated_artifacts(
                enrollment_database=enroll,
                acceptance_template={"accepted": True},
                agent_src="same",
                executor_src="same",
                expected_release_commit_sha="a" * 40,
                expected_device_id="d",
                expected_resource_id="r",
                expected_operation="start",
                acceptance_path=base / "a.json",
            )
            self.assertEqual(out["reason"], "agent_executor_hash_collision")

    def test_snapshot_phase_and_prometheus_registries(self):
        snap = adapter_priority_snapshot()
        self.assertEqual(snap["phase"], 28)
        self.assertGreaterEqual(snap["adapter_count"], 14)
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "r.sqlite"
            db.touch()
            os.chmod(db, 0o600)
            ready_snap = ready.build_ready_snapshot(
                database=db, stop_active=True, trusted_database=False
            )
            text = ready.render_prometheus_metrics(ready_snap)
            self.assertIn("infraops_production_registries_empty 1", text)
            self.assertIn("infraops_emergency_stop 1", text)

    def test_app_metrics_and_missing_routes(self):
        with p23.IsolatedExternalApp() as app:
            from urllib import request

            with request.urlopen(app.base_url + "/metrics", timeout=2) as resp:
                body = resp.read().decode()
            self.assertIn("mutations 0", body)
            with self.assertRaises(Exception):
                request.urlopen(app.base_url + "/nope", timeout=2)

    def test_app_post_body_and_invalid_length(self):
        from http.client import HTTPConnection

        with p23.IsolatedExternalApp() as app:
            self.assertTrue(app.recover()["recovered"])
            self.assertTrue(app.rollback()["rolled_back"])
            self.assertEqual((app.mutation_count, app.rollback_count), (1, 1))
            connection = HTTPConnection(app.host, app.port, timeout=2)
            self.addCleanup(connection.close)
            connection.request("POST", "/recover", headers={"Content-Length": "invalid"})
            with closing(connection.getresponse()) as response:
                self.assertEqual(response.status, 400)
                response.read()
            self.assertEqual(app.mutation_count, 1)

    def test_memory_runbook_mismatch(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "m.sqlite"
            db.touch()
            os.chmod(db, 0o600)
            p23.record_incident_memory(
                database=db,
                memory_id="m1",
                incident="i",
                fingerprint="fp",
                runbook="a",
                evidence={"ok": True},
            )
            decision = p23.incident_memory_reuse_decision(
                database=db, fingerprint="fp", preferred_runbook="b"
            )
            self.assertEqual(decision["reason"], "runbook_mismatch")

    def test_mode1_fence_inactive_and_missing_db(self):
        import sqlite3

        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            enroll = base / "e.sqlite"
            enroll.touch()
            os.chmod(enroll, 0o600)
            fence = base / "f.sqlite"
            with closing(sqlite3.connect(fence)) as db, db:
                db.execute(
                    """CREATE TABLE platform_fences (
                        token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT,
                        scope TEXT, state TEXT, incident TEXT, generation INTEGER,
                        operation TEXT, contract_version TEXT)"""
                )
                db.execute(
                    "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (3, "a" * 64, "systemd:u", "o", "s", "released", "i", 1, "start", "v1"),
                )
            os.chmod(fence, 0o600)
            inactive = p23.mode1_emergency_stop_and_fence_gate(
                enrollment_database=enroll,
                target="systemd-enrolled-start",
                version="v1",
                device_id="app1",
                resource_id="systemd:u",
                emergency_stop_active=False,
                fence_token=3,
                fence_database=fence,
                dispatch="a" * 64,
                incident="i",
                generation=1,
                operation="start",
                contract_version="v1",
                expected_owner="o",
            )
            self.assertTrue(
                inactive["reason"] in ("fence:fence_not_active", "fence_not_active", "fence_owner_required")
                or str(inactive["reason"]).startswith("fence:"),
                inactive,
            )
            missing = p23.mode1_emergency_stop_and_fence_gate(
                enrollment_database=enroll,
                target="systemd-enrolled-start",
                version="v1",
                device_id="app1",
                resource_id="systemd:u",
                emergency_stop_active=False,
                fence_token=3,
                fence_database=None,
            )
            self.assertEqual(missing["reason"], "fence_database_required")

    def test_multi_step_blocked_by_emergency_stop(self):
        with tempfile.TemporaryDirectory() as folder:
            journal = p23.MutationJournal(Path(folder) / "j.sqlite")
            out = p23.multi_step_dns_then_external_app(
                dns_name="stop.phase23.test.",
                dns_answer="10.0.0.9",
                dispatch="e" * 64,
                journal=journal,
                emergency_stop_active=True,
            )
            self.assertEqual(out["status"], "blocked")
            self.assertEqual(out["reason"], "emergency_stop_active")


if __name__ == "__main__":
    unittest.main()
