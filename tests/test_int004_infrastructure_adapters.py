"""INT-004: infrastructure adapter completion — fixtures/staging only."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from resolver.adapter_honesty import (
    HONESTY_CLASSES,
    annotate_honesty,
    classify_honesty,
    stamp_collector_honesty,
)
from resolver.adapter_priority import ADAPTER_PRIORITY, supported_adapter_inventory
from resolver.architecture.device_catalog import DEVICE_CATALOG
from resolver.production_adapter_runtime import (
    collect_docker,
    collect_loki,
    collect_ubuntu_nuc,
    run_real_adapter_collection,
)
from resolver.testing.hermetic_ssh import HermeticStubTransport

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "int004"

MANDATE_ADAPTERS = (
    "ubuntu_nuc",
    "docker",
    "mikrotik",
    "zyxel",
    "starlink",
    "teltonika",
    "qnap",
    "technitium",
    "cloudflare_tunnel",
    "grafana_prometheus",
    "loki",
    "fibaro",
    "plex",
)


def _load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class HonestyClassTests(unittest.TestCase):
    def test_vocabulary(self):
        self.assertEqual(HONESTY_CLASSES, frozenset({"unavailable", "stale", "inferred", "observed"}))

    def test_classify_unavailable_and_observed(self):
        self.assertEqual(classify_honesty(status="Not configured"), "unavailable")
        self.assertEqual(classify_honesty(status="ok", evidence_present=True), "observed")
        self.assertEqual(classify_honesty(status="stale"), "stale")
        self.assertEqual(classify_honesty(status="Degraded", evidence_present=True), "inferred")

    def test_annotate_stamps_payload(self):
        out = annotate_honesty({"status": "Not configured", "authority": "elevated"})
        self.assertEqual(out["honesty_class"], "unavailable")
        self.assertEqual(out["authority"], "none")
        self.assertFalse(out["automatic_write"])
        self.assertFalse(out["physical_writes"])
        self.assertFalse(out["production_go"])

    def test_f_honesty_2_force_clears_write_flags(self):
        out = annotate_honesty(
            {
                "status": "ok",
                "parsed": {"identity": "x"},
                "automatic_write": True,
                "physical_writes": True,
                "authority": "elevated",
            }
        )
        self.assertEqual(out["authority"], "none")
        self.assertFalse(out["automatic_write"])
        self.assertFalse(out["physical_writes"])
        self.assertFalse(out["production_go"])

    def test_f_honesty_1_observe_stub_not_observed(self):
        out = annotate_honesty(
            {
                "status": "ok",
                "adapter_status": "observe_stub",
                "live_adapter": False,
                "devices": [{"id": "x"}],
            }
        )
        self.assertEqual(out["honesty_class"], "unavailable")
        self.assertNotEqual(out["honesty_class"], "observed")

    def test_f_honesty_1b_live_adapter_false_not_observed(self):
        out = annotate_honesty(
            {
                "status": "ok",
                "live_adapter": False,
                "devices": [{"id": "x"}],
                "provenance": "bound",
            }
        )
        self.assertNotEqual(out["honesty_class"], "observed")
        self.assertEqual(out["honesty_class"], "unavailable")

    def test_f_honesty_5c_untrusted_provenance_not_observed(self):
        out = annotate_honesty(
            {
                "status": "ok",
                "parsed": {"identity": "x"},
                "provenance": "opener",
            }
        )
        self.assertNotEqual(out["honesty_class"], "observed")
        self.assertEqual(out["honesty_class"], "inferred")

    def test_f_honesty_5d_caller_trusted_labels_not_observed(self):
        for label in ("bound", "runner", "database"):
            out = annotate_honesty(
                {
                    "status": "ok",
                    "parsed": {"identity": "x"},
                    "provenance": label,
                }
            )
            self.assertNotEqual(out["honesty_class"], "observed", label)
            self.assertEqual(out["honesty_class"], "inferred", label)

    def test_f_honesty_5e_kwarg_cannot_override_injected_provenance(self):
        out = annotate_honesty(
            {
                "status": "ok",
                "parsed": {"identity": "x"},
                "provenance": "injected",
            },
            collector_established="bound",
        )
        self.assertNotEqual(out["honesty_class"], "observed")
        self.assertEqual(out["honesty_class"], "inferred")
        mismatched = annotate_honesty(
            {
                "status": "ok",
                "parsed": {"identity": "x"},
                "provenance": "runner",
            },
            collector_established="bound",
        )
        self.assertNotEqual(mismatched["honesty_class"], "observed")
        self.assertEqual(mismatched["honesty_class"], "inferred")

    def test_f_honesty_5f_matching_public_pair_not_observed(self):
        for label in ("bound", "runner", "database"):
            out = annotate_honesty(
                {
                    "status": "ok",
                    "parsed": {"identity": "x"},
                    "provenance": label,
                },
                collector_established=label,
            )
            self.assertNotEqual(out["honesty_class"], "observed", label)
            self.assertEqual(out["honesty_class"], "inferred", label)
        docker_like = annotate_honesty(
            {
                "status": "ok",
                "containers": [{"Id": "c" * 64, "State": "running"}],
                "provenance": "runner",
            },
            collector_established="runner",
        )
        self.assertNotEqual(docker_like["honesty_class"], "observed")
        self.assertEqual(docker_like["honesty_class"], "inferred")

    def test_f_honesty_5h_public_stamp_and_seal_not_observed(self):
        import resolver.adapter_honesty as honesty_mod

        payload = {
            "status": "ok",
            "parsed": {"identity": "x"},
            "provenance": "bound",
        }
        stamped = stamp_collector_honesty(payload, collector_established="bound")
        self.assertNotEqual(stamped["honesty_class"], "observed")
        self.assertEqual(stamped["honesty_class"], "inferred")
        self.assertFalse(hasattr(honesty_mod, "_COLLECTOR_SEAL"))
        forged = honesty_mod._stamp_honesty(
            payload, collector_established="bound", collector_seal=object()
        )
        self.assertNotEqual(forged["honesty_class"], "observed")
        self.assertEqual(forged["honesty_class"], "inferred")
        forged_true = honesty_mod._stamp_honesty(
            payload, collector_established="bound", collector_seal=True
        )
        self.assertNotEqual(forged_true["honesty_class"], "observed")
        self.assertEqual(forged_true["honesty_class"], "inferred")


class InventoryAuditTests(unittest.TestCase):
    def test_mandate_adapters_enrolled(self):
        inventory_ids = {row["id"] for row in supported_adapter_inventory()}
        for adapter_id in MANDATE_ADAPTERS:
            if adapter_id == "mikrotik":
                self.assertIn("mikrotik", inventory_ids)
                continue
            self.assertIn(adapter_id, inventory_ids, adapter_id)
            self.assertIn(adapter_id, ADAPTER_PRIORITY, adapter_id)

    def test_ubuntu_nuc_not_pi_alias(self):
        rows = {row["id"]: row for row in supported_adapter_inventory()}
        self.assertTrue(rows["ubuntu_nuc"].get("not_raspberry_pi"))
        self.assertTrue(rows["raspberry_pi"].get("not_ubuntu_nuc"))
        self.assertNotIn("ubuntu_host_adapter", rows["raspberry_pi"]["monitor_api"])
        self.assertIn("ubuntu_host_adapter", rows["ubuntu_nuc"]["monitor_api"])
        catalog_ids = {row.device_id for row in DEVICE_CATALOG}
        self.assertIn("ubuntu_nuc", catalog_ids)
        self.assertIn("loki", catalog_ids)
        self.assertIn("raspberry_pi_api", catalog_ids)


class UbuntuNucCollectorTests(unittest.TestCase):
    def test_unavailable_without_evidence(self):
        out = run_real_adapter_collection("ubuntu_nuc", {})
        self.assertEqual(out["status"], "Not configured")
        self.assertEqual(out["honesty_class"], "unavailable")
        self.assertTrue(out["not_raspberry_pi"])
        self.assertNotEqual(out.get("collector"), "raspberry_pi_fleet")

    def test_observed_from_fixture(self):
        obs = _load("nuc_observation.json")
        enrollment = [{"device": "nuc-lab-1", "require_independent_probes": True}]
        out = collect_ubuntu_nuc(observation=obs, enrollment=enrollment, now=1_700_000_000.0)
        self.assertEqual(out["adapter_id"], "ubuntu_nuc")
        self.assertEqual(out["status"], "ok")
        self.assertTrue(out["not_raspberry_pi"])
        stamped = run_real_adapter_collection(
            "ubuntu_nuc",
            {"observation": obs, "enrollment": enrollment, "now": 1_700_000_000.0},
        )
        # Fixture observation is injected — never live observed (F-HONESTY-5).
        self.assertEqual(stamped["status"], "ok")
        self.assertEqual(stamped["honesty_class"], "inferred")
        self.assertEqual(stamped.get("provenance"), "injected")
        self.assertIsNot(stamped.get("collector"), "raspberry_pi_fleet")

    def test_missing_independent_probes_unavailable(self):
        out = run_real_adapter_collection(
            "ubuntu_nuc",
            {
                "observation": {"monitoring_stack": {"grafana": "ok"}},
                "enrollment": [{"device": "nuc-lab-1", "require_independent_probes": True}],
                "now": 1.0,
            },
        )
        self.assertEqual(out["honesty_class"], "unavailable")
        self.assertEqual(out["reason"], "missing_independent_probes")

    def test_f_honesty_3_host_probes_only_not_observed(self):
        out = run_real_adapter_collection(
            "ubuntu_nuc",
            {
                "host_probes": {
                    "links": "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n",
                    "routes": "default via 192.168.7.1 dev eth0\n",
                    "dns_ok": True,
                    "internet_ok": True,
                    "management_ok": True,
                },
                "now": 8.0,
            },
        )
        self.assertNotEqual(out["honesty_class"], "observed")
        self.assertEqual(out["reason"], "host_probes_without_independent_control_plane")
        self.assertIsNone(out.get("control_plane"))

    def test_f_func_2_invalid_host_probes_fail_closed(self):
        out = run_real_adapter_collection(
            "ubuntu_nuc",
            {"host_probes": {"links": ["not", "a", "string"]}, "now": 9.0},
        )
        self.assertEqual(out["honesty_class"], "unavailable")
        self.assertEqual(out["reason"], "invalid_host_probes")
        self.assertFalse(out["automatic_write"])
        self.assertFalse(out["physical_writes"])


class DockerCollectorTests(unittest.TestCase):
    def test_unavailable_without_enrollment(self):
        out = run_real_adapter_collection("docker", {})
        self.assertEqual(out["status"], "Not configured")
        self.assertEqual(out["honesty_class"], "unavailable")

    def test_degraded_from_fixture_observations(self):
        rows = _load("docker_observations.json")
        out = collect_docker(observations=rows, now=1_700_000_000.0)
        self.assertEqual(out["status"], "Degraded")
        self.assertEqual(out["running_count"], 1)
        stamped = run_real_adapter_collection(
            "docker", {"observations": rows, "now": 1_700_000_000.0}
        )
        self.assertEqual(stamped["honesty_class"], "inferred")
        self.assertEqual(stamped["authority"], "none")
        self.assertFalse(stamped["automatic_write"])

    def test_runner_path_observe_only(self):
        container_id = "c" * 64

        def runner(argv):
            self.assertEqual(argv[0], "/usr/bin/docker")
            return "\n".join(
                [
                    container_id,
                    "running",
                    "2024-01-01T00:00:00Z",
                    "unless-stopped",
                    "healthy",
                    "/grafana",
                ]
            )

        enrollment = [
            {
                "instance": "loki:3100",
                "service": "loki",
                "probe": "http://loki:3100/ready",
            }
        ]
        # enrollment alone without container_id → Unknown, not invented healthy
        out = annotate_honesty(collect_docker(enrollment=enrollment, runner=runner, now=2.0))
        self.assertEqual(out["status"], "Unknown")
        self.assertEqual(out["honesty_class"], "inferred")

    def test_f_honesty_5g_unused_runner_list_enrollment_not_bound(self):
        calls = {"n": 0}

        def runner(argv):
            calls["n"] += 1
            raise AssertionError("runner must not run without container_id")

        out = run_real_adapter_collection(
            "docker",
            {
                "enrollment": [
                    {
                        "instance": "loki:3100",
                        "service": "loki",
                        "probe": "http://loki:3100/ready",
                    }
                ],
                "runner": runner,
                "now": 2.0,
            },
        )
        self.assertEqual(calls["n"], 0)
        self.assertEqual(out["status"], "Unknown")
        self.assertNotEqual(out.get("provenance"), "bound")
        self.assertEqual(out.get("provenance"), "injected")
        self.assertNotEqual(out["honesty_class"], "observed")
        self.assertEqual(out["honesty_class"], "inferred")


class LokiGrafanaCollectorTests(unittest.TestCase):
    def test_loki_unavailable_without_opener(self):
        out = run_real_adapter_collection("loki", {})
        self.assertEqual(out["honesty_class"], "unavailable")
        self.assertEqual(out["adapter_id"], "loki")

    def test_loki_probe_fixture(self):
        out = collect_loki(probe={"status": "healthy"}, now=3.0)
        self.assertEqual(out["status"], "ok")
        self.assertTrue(out["loki_up"])
        stamped = run_real_adapter_collection("loki", {"probe": {"status": "healthy"}, "now": 3.0})
        self.assertEqual(stamped["status"], "ok")
        self.assertEqual(stamped["honesty_class"], "inferred")
        self.assertEqual(stamped.get("provenance"), "injected")

    def test_grafana_prometheus_fixture(self):
        probes = _load("monitoring_probes.json")
        out = run_real_adapter_collection(
            "grafana_prometheus", {"probes": probes, "now": 4.0}
        )
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["honesty_class"], "inferred")
        self.assertTrue(out["loki_up"])
        self.assertFalse(out["automatic_write"])
        self.assertFalse(out["physical_writes"])

    def test_f_honesty_4_loki_down_not_ok(self):
        out = run_real_adapter_collection(
            "grafana_prometheus",
            {
                "probes": {
                    "prometheus_up": True,
                    "grafana_up": True,
                    "loki_up": False,
                    "freshness_ok": True,
                },
                "now": 4.0,
            },
        )
        self.assertEqual(out["status"], "Degraded")
        self.assertNotEqual(out["honesty_class"], "observed")
        self.assertFalse(out["loki_up"])

    def test_f_honesty_4b_omitted_loki_not_ok(self):
        out = run_real_adapter_collection(
            "grafana_prometheus",
            {
                "probes": {
                    "prometheus_up": True,
                    "grafana_up": True,
                    "freshness_ok": True,
                },
                "now": 4.0,
            },
        )
        self.assertNotEqual(out["status"], "ok")
        self.assertNotEqual(out["honesty_class"], "observed")
        self.assertIsNone(out.get("loki_up"))

    def test_f_honesty_5b_unused_opener_fake_direct_not_observed(self):
        calls = {"n": 0}

        class BoomOpener:
            def open(self, *args, **kwargs):
                calls["n"] += 1
                raise AssertionError("opener must not run when probes are injected")

        out = run_real_adapter_collection(
            "grafana_prometheus",
            {
                "probes": {
                    "prometheus_up": True,
                    "grafana_up": True,
                    "loki_up": True,
                    "direct": {"prometheus": {"status": "healthy"}},
                    "freshness_ok": True,
                },
                "opener": BoomOpener(),
                "now": 4.0,
            },
        )
        self.assertEqual(calls["n"], 0)
        self.assertEqual(out.get("provenance"), "injected")
        self.assertNotEqual(out["honesty_class"], "observed")
        self.assertEqual(out["honesty_class"], "inferred")


class ReusedCollectorHonestyTests(unittest.TestCase):
    def test_mikrotik_requires_transport(self):
        out = run_real_adapter_collection("mikrotik", {})
        self.assertEqual(out["honesty_class"], "unavailable")

    def test_mikrotik_observed_with_transport(self):
        out = run_real_adapter_collection(
            "ccr2004",
            {
                "transport": lambda: {
                    "system_identity": {"name": "CCR2004-Core"},
                    "system_resource": {"version": "7.14", "board-name": "CCR2004"},
                    "interfaces": [{"name": "ether1"}],
                },
                "now": 5.0,
            },
        )
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["honesty_class"], "observed")
        self.assertEqual(out.get("provenance"), "bound")
        self.assertFalse(out["automatic_write"])
        self.assertFalse(out["physical_writes"])

    def test_wan_families_require_enrollment(self):
        for family in ("starlink", "teltonika"):
            out = run_real_adapter_collection(family, {})
            self.assertEqual(out["honesty_class"], "unavailable", family)

    def test_plex_blocked_without_qnap(self):
        out = run_real_adapter_collection(
            "plex",
            {"observation": {"machine_identifier": "abc"}, "qnap_ok": False, "now": 6.0},
        )
        self.assertEqual(out["status"], "Blocked")
        self.assertEqual(out["honesty_class"], "inferred")

    def test_cloudflare_and_fibaro_unavailable(self):
        self.assertEqual(
            run_real_adapter_collection("cloudflare_tunnel", {})["honesty_class"],
            "unavailable",
        )
        self.assertEqual(run_real_adapter_collection("fibaro", {})["honesty_class"], "unavailable")

    def test_f_honesty_obs_qnap_auth_probe_observed(self):
        calls = {"n": 0}

        def auth_probe(profile):
            calls["n"] += 1
            return True

        out = run_real_adapter_collection(
            "qnap",
            {
                "auth_probe": auth_probe,
                "profile": {"host": "qnap.local", "username": "ro"},
                "now": 10.0,
            },
        )
        self.assertEqual(calls["n"], 1)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out.get("provenance"), "bound")
        self.assertEqual(out["honesty_class"], "observed")

        unused = run_real_adapter_collection(
            "qnap", {"auth_probe": auth_probe, "now": 10.0}
        )
        self.assertEqual(calls["n"], 1)
        self.assertEqual(unused["honesty_class"], "unavailable")

        session = run_real_adapter_collection(
            "qnap",
            {
                "session": {
                    "session_id": "abc123sid",
                    "issued_at": 10.0,
                    "transport": "https",
                },
                "now": 10.0,
            },
        )
        self.assertEqual(session.get("provenance"), "injected")
        self.assertNotEqual(session["honesty_class"], "observed")
        self.assertEqual(session["honesty_class"], "inferred")

    def test_f_honesty_obs_fibaro_malachov_sqlite(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = str(Path(tmp) / "empty.sqlite")
            fibaro_empty = run_real_adapter_collection(
                "fibaro", {"database": empty, "now": 11.0}
            )
            self.assertEqual(fibaro_empty.get("provenance"), "database")
            self.assertNotEqual(fibaro_empty["honesty_class"], "observed")
            self.assertIn(fibaro_empty["honesty_class"], ("inferred", "unavailable"))

            mal_empty = run_real_adapter_collection(
                "malachov", {"database": empty, "now": 11.0}
            )
            self.assertEqual(mal_empty.get("provenance"), "database")
            self.assertNotEqual(mal_empty["honesty_class"], "observed")

            fib_db = str(Path(tmp) / "fibaro.sqlite")
            import sqlite3
            from contextlib import closing

            with closing(sqlite3.connect(fib_db)) as db, db:
                db.execute(
                    "CREATE TABLE fibaro_health_latest (device TEXT, observed REAL, result TEXT)"
                )
                db.execute(
                    "INSERT INTO fibaro_health_latest VALUES (?,?,?)",
                    ("hc3", 11.0, json.dumps({"controller": "ok", "resources": []})),
                )
                db.execute(
                    "CREATE TABLE fibaro_health_history (seq INTEGER PRIMARY KEY, device TEXT, resource TEXT, status TEXT, observed REAL)"
                )
            fibaro = run_real_adapter_collection("fibaro", {"database": fib_db, "now": 11.0})
            self.assertEqual(fibaro["status"], "ok")
            self.assertEqual(fibaro.get("provenance"), "database")
            self.assertEqual(fibaro["honesty_class"], "observed")

            mal_db = str(Path(tmp) / "mal.sqlite")
            with closing(sqlite3.connect(mal_db)) as db, db:
                db.execute(
                    "CREATE TABLE malachov_latest (device TEXT, observed REAL, result TEXT)"
                )
                db.execute(
                    "INSERT INTO malachov_latest VALUES (?,?,?)",
                    ("sensor-1", 11.0, json.dumps({"status": "ok"})),
                )
            mal = run_real_adapter_collection("malachov", {"database": mal_db, "now": 11.0})
            self.assertEqual(mal["status"], "ok")
            self.assertEqual(mal.get("provenance"), "database")
            self.assertEqual(mal["honesty_class"], "observed")

            missing_fibaro = run_real_adapter_collection("fibaro", {})
            self.assertEqual(missing_fibaro["honesty_class"], "unavailable")
            missing_mal = run_real_adapter_collection("malachov", {})
            self.assertEqual(missing_mal["honesty_class"], "unavailable")

    def test_f_honesty_obs_wan_live_path_observed(self):
        def reader(probe, now):
            return (1.0, now)

        enrollment = [
            {
                "id": "starlink",
                "family": "starlink",
                "expected_active": True,
                "probes": ["sl-a", "sl-b", "sl-c"],
                "dns_probe": "sl-dns",
                "management_probe": "sl-mgmt",
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            database = str(Path(tmp) / "wan.sqlite")
            out = run_real_adapter_collection(
                "wan",
                {
                    "database": database,
                    "enrollment": enrollment,
                    "reader": reader,
                    "management_reader": reader,
                    "now": 12.0,
                },
            )
            self.assertEqual(out["status"], "ok")
            self.assertEqual(out.get("provenance"), "database")
            self.assertEqual(out["honesty_class"], "observed")
        omitted = run_real_adapter_collection("wan", {})
        self.assertEqual(omitted["honesty_class"], "unavailable")

    def test_systemd_from_observation(self):
        out = run_real_adapter_collection(
            "systemd",
            {
                "observations": [
                    {
                        "unit": "infraops-agent.service",
                        "ActiveState": "active",
                        "InvocationID": "inv-1",
                    }
                ],
                "now": 7.0,
            },
        )
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["honesty_class"], "inferred")
        self.assertEqual(out.get("provenance"), "injected")


class HermeticFakeIsolationTests(unittest.TestCase):
    def test_testing_surface_reexports_bind_safe_stub(self):
        """BUILD-003 embeds ssh_transport — class body stays there; tests import via testing."""
        import resolver.ssh_transport as ssh_mod

        self.assertIs(HermeticStubTransport, ssh_mod.HermeticStubTransport)
        source = Path(ssh_mod.__file__).read_text(encoding="utf-8")
        self.assertIn("class HermeticStubTransport", source)
        testing_src = Path(HermeticStubTransport.__module__.replace(".", "/") + ".py")
        # Prefer importing through resolver.testing for INT-004 isolation intent.
        self.assertEqual(HermeticStubTransport.__module__, "resolver.ssh_transport")


class CleanArchitectureWrappersTests(unittest.TestCase):
    def test_thin_wrappers_dispatch(self):
        from resolver.infrastructure.adapters import docker as docker_ad
        from resolver.infrastructure.adapters import loki as loki_ad
        from resolver.infrastructure.adapters import ubuntu_nuc as nuc_ad

        self.assertEqual(nuc_ad.collect({})["adapter_id"], "ubuntu_nuc")
        self.assertEqual(docker_ad.collect({})["honesty_class"], "unavailable")
        self.assertEqual(loki_ad.collect({})["honesty_class"], "unavailable")


class StagingSqliteNucTests(unittest.TestCase):
    def test_stale_snapshot_from_database(self):
        from resolver.nuc_control_plane import nuc_control_plane_collect

        obs = _load("nuc_observation.json")
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "nuc.sqlite")
            nuc_control_plane_collect(
                db,
                [{"device": "nuc-lab-1", "require_independent_probes": True}],
                obs,
                now=100.0,
            )
            out = run_real_adapter_collection(
                "ubuntu_nuc", {"database": db, "now": 100.0 + 2000.0}
            )
            self.assertEqual(out["status"], "stale")
            self.assertEqual(out["honesty_class"], "stale")

            fresh = run_real_adapter_collection(
                "ubuntu_nuc", {"database": db, "now": 100.0 + 30.0}
            )
            self.assertEqual(fresh["status"], "ok")
            self.assertEqual(fresh["honesty_class"], "observed")
            self.assertEqual(fresh.get("provenance"), "database")


if __name__ == "__main__":
    unittest.main()
