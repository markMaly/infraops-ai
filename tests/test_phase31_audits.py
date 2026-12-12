"""Phase XXXI — mandatory WAN enrollment, trusted family, DNS authenticity, Mode1 bind."""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from resolver.adapter_priority import (
    enroll_wan_mutation_path,
    mint_wan_admission_token,
    technitium_redundancy_guard,
    wan_mutation_guard,
)
from resolver.phase29_worker_adapters import continuous_worker_adapter_tick, discover_adapter_capability
from resolver.production_adapter_runtime import (
    collect_homebridge,
    collect_qnap,
    collect_technitium_peer,
    collect_wan_paths,
)


class Phase31Audits(unittest.TestCase):
    def setUp(self):
        self.now = time.time()
        self.tmp = tempfile.mkdtemp()
        self.enroll_db = str(Path(self.tmp) / "wan-enroll.sqlite")
        self.lock_db = str(Path(self.tmp) / "wan-lock.sqlite")

    def _path(self, pid, family, **extra):
        row = {
            "id": pid,
            "family": family,
            "status": "healthy",
            "observed": self.now,
            "management_ok": True,
            "management_source": "independent_probe",
            "reachability_ok": True,
        }
        row.update(extra)
        return row

    def _enroll(self, path_id="starlink", family="starlink", device_id="ccr", op="disable_path"):
        return enroll_wan_mutation_path(
            self.enroll_db,
            path_id=path_id,
            family=family,
            device_id=device_id,
            operation=op,
            release_commit_sha="a" * 40,
            now=self.now,
        )

    def test_aud001_wan_enrollment_mandatory(self):
        paths = [self._path("starlink", "starlink"), self._path("teltonika", "teltonika")]
        denied = wan_mutation_guard(
            paths=paths,
            target_path="starlink",
            contract={"operation": "disable_path"},
            inventory=paths,
        )
        self.assertEqual(denied["reason"], "wan_enrollment_required")

    def test_aud002_family_from_enrollment_not_substring(self):
        enrollment = [
            {
                "id": "primary-path",
                "family": "starlink",
                "expected_active": True,
                "probes": ["a", "b", "c"],
                "dns_probe": "d",
                "management_probe": "m1",
            },
            {
                "id": "backup-path",
                "family": "teltonika",
                "expected_active": True,
                "probes": ["e", "f", "g"],
                "dns_probe": "h",
                "management_probe": "m2",
            },
        ]
        database = str(Path(self.tmp) / "wan.sqlite")

        def reader(probe, now):
            return (1.0, now)

        wan = collect_wan_paths(
            database=database,
            enrollment=enrollment,
            reader=reader,
            management_reader=reader,
            now=self.now,
        )
        by_id = {p["id"]: p for p in wan["paths"]}
        self.assertEqual(by_id["primary-path"]["family"], "starlink")
        self.assertEqual(by_id["backup-path"]["family"], "teltonika")
        self.assertEqual(by_id["primary-path"]["management_source"], "independent_probe")
        self.assertTrue(by_id["primary-path"]["management_ok"])
        # Substring alone does not invent family when enrollment omits it.
        bare = [
            {
                "id": "starlink-looking",
                "expected_active": True,
                "probes": ["i", "j", "k"],
                "dns_probe": "l",
            }
        ]
        wan2 = collect_wan_paths(
            database=str(Path(self.tmp) / "wan2.sqlite"),
            enrollment=bare,
            reader=reader,
            now=self.now,
        )
        self.assertIsNone(wan2["paths"][0]["family"])

    def test_aud003_management_must_be_independent(self):
        self._enroll()
        enroll_wan_mutation_path(
            self.enroll_db,
            path_id="teltonika",
            family="teltonika",
            device_id="ccr",
            operation="disable_path",
            release_commit_sha="a" * 40,
            now=self.now,
        )
        paths = [
            self._path("starlink", "starlink", management_source="derived_from_reachability"),
            self._path("teltonika", "teltonika"),
        ]
        denied = wan_mutation_guard(
            paths=paths,
            target_path="starlink",
            contract={"operation": "disable_path", "require_dual_path": True},
            inventory=paths,
            enrollment_database=self.enroll_db,
            device_id="ccr",
            resource_id="starlink",
            release_commit_sha="a" * 40,
            dispatch="d" * 64,
            fence_token=1,
            lock_database=self.lock_db,
            now=self.now,
        )
        self.assertEqual(denied["reason"], "wan_management_not_independent")

    def test_aud004_dns_no_expected_echo(self):
        bad = collect_technitium_peer(
            peer="dns2",
            probe=lambda _p: {
                "udp_ok": True,
                "tcp_ok": True,
                "peer_healthy": True,
                "expected_a": "10.0.0.1",
                "name": "canary.",
            },
            expected_record={"name": "canary.", "expected_a": "10.0.0.1"},
            now=self.now,
        )
        self.assertEqual(bad["reason"], "dns_expected_echoed_as_observed")
        good = collect_technitium_peer(
            peer="dns2",
            probe=lambda _p: {
                "udp_ok": True,
                "tcp_ok": True,
                "peer_healthy": True,
                "observed_a": "10.0.0.1",
                "identity": ".23", "observed": self.now, "topology_generation": 2,
                "verifier_id": "lab", "udp_answer_a": "10.0.0.1", "tcp_answer_a": "10.0.0.1",
                "name": "canary.",
                "address": "192.168.7.23",
            },
            expected_record={"name": "canary.", "expected_a": "10.0.0.1"},
            topology_generation=2,
            now=self.now,
        )
        self.assertTrue(good["peer_healthy"])
        self.assertEqual(good["observed_a"], "10.0.0.1")
        self.assertTrue(good["record_match"])

    def test_dns_rejects_missing_stale_or_conflicting_evidence(self):
        raw = {"udp_ok": True, "tcp_ok": True, "peer_healthy": True,
               "identity": ".23", "address": "192.168.7.23",
               "observed": self.now, "topology_generation": 2, "verifier_id": "lab",
               "name": "canary.lab.", "observed_a": "10.0.0.1",
               "udp_answer_a": "10.0.0.1", "tcp_answer_a": "10.0.0.1"}
        args = {"peer": "dns2", "expected_record": {"name": "canary.lab.", "expected_a": "10.0.0.1"},
                "topology_generation": 2, "now": self.now}
        self.assertTrue(collect_technitium_peer(**args, probe=lambda _: raw)["peer_healthy"])
        for key in raw:
            with self.subTest(missing=key):
                evidence = {k: v for k, v in raw.items() if k != key}
                self.assertFalse(collect_technitium_peer(**args, probe=lambda _: evidence)["peer_healthy"])
        for override in ({"observed": self.now - 16}, {"observed": self.now + 1},
                         {"observed": float("nan")}, {"address": "192.168.7.36"},
                         {"topology_generation": 3}, {"tcp_answer_a": "10.0.0.2"}):
            with self.subTest(override=override):
                self.assertFalse(collect_technitium_peer(**args, probe=lambda _: {**raw, **override})["peer_healthy"])

    def test_aud005_qnap_auth_probe(self):
        denied = collect_qnap(auth_probe=lambda p: True)
        self.assertEqual(denied["status"], "Not configured")
        ok = collect_qnap(
            auth_probe=lambda profile: profile.get("username") == "nas",
            profile={"username": "nas", "password": "secret", "endpoint": "https://qnap.example/"},
            now=self.now,
        )
        self.assertEqual(ok["status"], "ok")
        self.assertTrue(ok["auth_ok"])
        self.assertNotIn("secret", str(ok.get("profile_redacted")))

    def test_aud006_007_admission_binds_execution_and_mode1(self):
        self._enroll()
        enroll_wan_mutation_path(
            self.enroll_db,
            path_id="teltonika",
            family="teltonika",
            device_id="ccr",
            operation="disable_path",
            release_commit_sha="a" * 40,
            now=self.now,
        )
        paths = [self._path("starlink", "starlink"), self._path("teltonika", "teltonika")]
        dispatch = "e" * 64
        admit = wan_mutation_guard(
            paths=paths,
            target_path="starlink",
            contract={"operation": "disable_path", "require_dual_path": True},
            inventory=paths,
            enrollment_database=self.enroll_db,
            device_id="ccr",
            resource_id="starlink",
            release_commit_sha="a" * 40,
            dispatch=dispatch,
            fence_token=3,
            claim_id="c1",
            lock_database=self.lock_db,
            now=self.now,
        )
        self.assertTrue(admit["allowed"], admit)
        self.assertTrue(admit["binds_execution"])
        expected = mint_wan_admission_token(
            dispatch=dispatch, fence_token=3, operation="disable_path", target_path="starlink"
        )
        self.assertEqual(admit["admission_token"], expected)

        cases = [{"id": "c0", "device": "core", "phase": "ready", "adapter": "starlink", "next_at": 1}]
        tick = continuous_worker_adapter_tick(
            cases=cases,
            topology_by_device={"core": {"level": "P0", "rank": 0}},
            wan_paths=paths,
            wan_target="starlink",
            wan_contract={"operation": "disable_path", "require_dual_path": True},
            wan_admission_kwargs={
                "inventory": paths,
                "enrollment_database": self.enroll_db,
                "device_id": "ccr",
                "resource_id": "starlink",
                "release_commit_sha": "a" * 40,
                "dispatch": dispatch,
                "fence_token": 3,
                "claim_id": "c1",
                "lock_database": self.lock_db,
            },
            execution={
                "drive": True,
                "require_admission_token": "deadbeef",
                "adapter_id": "systemd",
                "transport": object(),
                "dispatch": dispatch,
                "fence_token": 3,
                "fence_database": str(Path(self.tmp) / "f.sqlite"),
                "ledger_database": str(Path(self.tmp) / "l.sqlite"),
                "incident": "i1",
                "generation": 1,
                "expected_owner": "owner",
                "enrollment_database": str(Path(self.tmp) / "e.sqlite"),
                "device_id": "nuc",
                "release_commit_sha": "b" * 40,
                "independent_verifier": lambda **k: {"ok": True},
            },
            now=self.now,
        )
        self.assertIn(tick["phase"], (34, 35, 36))
        self.assertTrue(tick["mode1"]["planning"])
        self.assertTrue(tick["mode1"]["admitted"])
        self.assertEqual(tick["execution"]["reason"], "admission_execution_token_mismatch")
        self.assertFalse(tick["authorize_mutation"])

    def test_wan_requires_exact_resource_inventory_and_lock(self):
        self._enroll()
        paths = [self._path("starlink", "starlink"), self._path("teltonika", "teltonika")]
        args = {
            "paths": paths,
            "target_path": "starlink",
            "contract": {"operation": "disable_path"},
            "inventory": paths,
            "enrollment_database": self.enroll_db,
            "device_id": "ccr",
            "resource_id": "starlink",
            "release_commit_sha": "a" * 40,
            "dispatch": "f" * 64,
            "fence_token": 1,
            "claim_id": "c1",
            "lock_database": self.lock_db,
            "now": self.now,
        }
        for override, reason in (
            ({"resource_id": "teltonika"}, "wan_enrollment_target_mismatch"),
            ({"inventory": paths[:1]}, "wan_path_not_in_trusted_inventory"),
            ({"lock_database": None}, "wan_lock_database_required"),
            ({"paths": paths + [dict(paths[0], management_ok=False)]}, "conflicting_path_observations"),
        ):
            with self.subTest(reason=reason):
                result = wan_mutation_guard(**{**args, **override})
                self.assertFalse(result["allowed"], result)
                self.assertEqual(result["reason"], reason)

    def test_redundancy_lock_cannot_change_target_or_fence_on_same_dispatch(self):
        from resolver.adapter_priority import (
            technitium_acquire_redundancy_lock,
            wan_acquire_redundancy_lock,
        )

        for acquire, key, first, second in (
            (wan_acquire_redundancy_lock, "path_id", "starlink", "teltonika"),
            (technitium_acquire_redundancy_lock, "peer", "dns1", "dns2"),
        ):
            with self.subTest(group=key):
                args = {"database": self.lock_db, "dispatch": "b" * 64,
                        "fence_token": 1, "now": self.now, key: first}
                self.assertTrue(acquire(**args)["acquired"])
                self.assertFalse(acquire(**{**args, key: second})["acquired"])
                self.assertFalse(acquire(**{**args, "fence_token": 2})["acquired"])
                self.assertTrue(acquire(**args)["acquired"])

    def test_worker_denies_unbound_or_missing_incident_without_engine_call(self):
        from unittest.mock import patch

        ready = {"id": "i1", "device": "nuc", "phase": "ready",
                 "generation": 1, "adapter": "systemd", "resource_id": "unit-a",
                 "operation": "start", "next_at": 1}
        execution = {"drive": True, "adapter_id": "systemd", "incident": "i1",
                     "device_id": "nuc", "generation": 1}
        scenarios = (
            ([], execution, {}, "no_runnable_incident"),
            ([ready], {**execution, "adapter_id": "docker"}, {}, "execution_adapter_mismatch"),
            ([ready], {**execution, "generation": 2}, {}, "execution_case_mismatch"),
            ([ready], execution, {"wan_paths": [], "wan_target": "starlink",
                                  "wan_contract": {"operation": "disable_path"}}, "wan_admission_denied"),
            ([ready], execution, {"technitium": {"requested_peer": "dns1",
                                                "action": "zone_wipe"}}, "technitium_admission_denied"),
            ([{**ready, "adapter": "technitium"}], execution, {}, "guarded_transport_binding_required"),
        )
        with patch("resolver.phase29_worker_adapters.continuous_worker_drive_accepted_recovery") as drive:
            for cases, request, kwargs, reason in scenarios:
                with self.subTest(reason=reason):
                    tick = continuous_worker_adapter_tick(
                        cases=cases, execution=request, now=self.now, **kwargs
                    )
                    self.assertEqual(tick["execution"]["reason"], reason)
                    self.assertFalse(tick["worker_integrated"])
            drive.assert_not_called()

    def test_dns_guard_requires_registered_contract_and_enrollment(self):
        from unittest.mock import patch

        args = {"database": self.lock_db, "requested_peer": "dns1",
                "action": "start", "dispatch": "f" * 64, "fence_token": 1,
                "independent_peer_probe": lambda _: {"peer_healthy": True},
                "now": self.now}
        with patch("resolver.adapter_priority.technitium_acquire_redundancy_lock") as lock:
            missing = technitium_redundancy_guard(**args)
            self.assertFalse(missing["allowed"])
            self.assertEqual(missing["reason"], "technitium_enrollment_required")
            unsupported = technitium_redundancy_guard(
                **args, enrollment_database=self.enroll_db,
                device_id="dns1", resource_id="systemd:technitium.service",
                release_commit_sha="a" * 40, emergency_stop_probe=lambda: False
            )
            self.assertFalse(unsupported["allowed"])
            # Contract is registered in XXXII; empty enrollment DB still denies.
            self.assertIn(
                unsupported["reason"],
                (
                    "technitium_not_enrolled",
                    "not_enrolled",
                    "enrollment_db_missing",
                    "enrollment_missing",
                    "technitium_enrollment_identity_required",
                ),
            )
            self.assertNotEqual(unsupported["reason"], "ok")
            lock.assert_not_called()

    def test_aud008_homebridge_collector(self):
        missing = collect_homebridge()
        self.assertEqual(missing["status"], "Not configured")
        enrolled = {"health_url": "https://hb.lab/enrolled-health"}
        need_http = collect_homebridge(enrollment=enrolled)
        self.assertEqual(need_http["reason"], "homebridge_http_transport_required")
        ok = collect_homebridge(
            enrollment=enrolled,
            http_get=lambda url: {"status": "ok", "bridge_ok": True, "child_bridges": []},
            now=self.now,
        )
        self.assertEqual(ok["status"], "ok")
        self.assertTrue(ok["homekit_pairing_reset_forbidden"])

    def test_capability_still_fail_closed(self):
        self.assertEqual(discover_adapter_capability("qnap", {})["status"], "Not configured")


if __name__ == "__main__":
    unittest.main()
