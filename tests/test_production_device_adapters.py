import importlib.util
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
from resolver import production_device_adapters as adapter

try:
    spec=importlib.util.spec_from_file_location("device_write_helper",Path(__file__).resolve().parents[1]/"scripts/device_write_helper.py")
    helper=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
except ModuleNotFoundError as exc:  # fcntl is Linux-only; CI runs helper tests there
    if getattr(exc, "name", None) != "fcntl":
        raise
    helper=None


def _require_helper():
    if helper is None:
        raise unittest.SkipTest("device_write_helper requires fcntl (Linux)")


def _enrollment_ok(*_args, **_kwargs):
    """Unit-test enrollment double — Phase XXI worker/verified tests use real enrollment."""
    return {"allowed": True, "reason": "ok", "artifact_sha256": "a" * 64, "enrollment_id": 1}


class ProductionHostFlows(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"writes.sqlite"
        self.unit="dns.service"
        self.old="a"*32
        self.new="b"*32
        self.state="failed:"+self.old
        self.policy={"systemd":{self.unit:["start","restart"]}}
        self.calls=[]
    def run_command(self,argv):
        if argv[1]=="show":
            state,invocation=self.state.split(":")
            return "ActiveState="+state+"\nInvocationID="+invocation
        self.calls.append(argv)
        self.state="active:"+self.new
        return ""
    def execute(self,token=1,dispatch="a"*64,expected=None,run=None,stop=lambda:False):
        _require_helper()
        return helper.execute(self.db,self.policy,"systemd",self.unit,"start",token,dispatch,expected or "failed:"+self.old,run=run or self.run_command,stop=stop)
    def test_completed_and_duplicate_after_restart(self):
        self.assertEqual(self.execute(),"applied")
        self.assertEqual(self.execute(),"duplicate")
        self.assertEqual(self.execute(2),"identity_conflict")
        self.state="failed:"+self.old
        self.assertEqual(self.execute(1,"b"*64),"blocked")
        self.assertEqual(len(self.calls),1)
    def test_lost_response_quarantines_even_new_token(self):
        def lost(argv):
            result=self.run_command(argv)
            if argv[1]!="show":
                raise TimeoutError("lost response")
            return result
        with self.assertRaises(TimeoutError):
            self.execute(run=lost)
        self.state="failed:"+self.old
        self.assertEqual(self.execute(2,"b"*64),"blocked")
        self.assertEqual(self.execute(),"duplicate")
        self.assertEqual(len(self.calls),1)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT status FROM host_writes").fetchone(),("applying",))
    def test_state_conflict_and_stop_never_write(self):
        self.state="active:"+self.new
        self.assertEqual(self.execute(),"blocked")
        self.state="failed:"+self.old
        self.assertEqual(self.execute(stop=lambda:True),"blocked")
        self.assertEqual(self.calls,[])
    def test_stop_after_durable_claim(self):
        def stop():
            if not self.db.exists():
                return False
            with sqlite3.connect(self.db) as db:
                return bool(db.execute("SELECT 1 FROM host_writes").fetchone())
        self.assertEqual(self.execute(stop=stop),"blocked")
        self.assertEqual(self.calls,[])
    def test_service_transport_to_real_helper_logic(self):
        _require_helper()
        config={"device_fencing":"host-helper-v1"}
        def ssh(cfg,command):
            self.assertEqual(cfg,config)
            prefix,kind,target,action,token,dispatch,expected=command.split()[2:]
            self.assertEqual(prefix,"/usr/local/sbin/infraops-device-write")
            result=helper.execute(self.db,self.policy,kind,target,action,int(token),dispatch,expected,run=self.run_command)
            return (0 if result=="applied" else 1,result)
        claim={"status":"claimed","dispatch":"a"*64,"executor_id":"test-exec"}
        def finalize(_claim, **kwargs):
            if kwargs.get("applied") is True and kwargs.get("independent_verified") is True:
                return {"status":"ok","outcome":"verified_automatic_repair"}
            return {"status":"ok","outcome":"failed"}
        with patch.object(adapter,"production_dispatch_token",return_value=9),patch.object(
            adapter,"_load_authorize_transport_write",return_value=lambda **kwargs:{"allowed":True,"reason":"ok"}
        ),patch.object(
            adapter,"_require_enrollment_if_configured",side_effect=_enrollment_ok
        ),patch.object(
            adapter,"_claim_before_production_write",return_value=claim
        ),patch.object(
            adapter,"_finalize_production_write",side_effect=finalize,
        ),patch.object(
            adapter,"_mark_claim_verifying",return_value={"status":"ok"},
        ),patch.object(adapter,"executor_stop_active",return_value=False):
            self.assertTrue(adapter.production_service_write(
                config,"dns1",self.unit,"start","a"*64,
                {"ActiveState":"failed","InvocationID":self.old},ssh,
                verify=lambda: {"ActiveState":"active","InvocationID":"inv-new"},
            ))
            # Helper duplicate protection — second start is not applied.
            self.assertFalse(adapter.production_service_write(
                config,"dns1",self.unit,"start","a"*64,
                {"ActiveState":"failed","InvocationID":self.old},ssh,
                verify=lambda: {"ActiveState":"active","InvocationID":"inv-new"},
            ))
        self.assertEqual(len(self.calls),1)

    def test_service_write_requires_claim_before_ssh(self):
        """Production path must claim ownership; missing claim never reaches SSH."""
        config={"device_fencing":"host-helper-v1"}
        ssh=Mock(return_value=(0,"applied"))
        with patch.object(adapter,"production_dispatch_token",return_value=9),patch.object(
            adapter,"_load_authorize_transport_write",return_value=lambda **kwargs:{"allowed":True,"reason":"ok"}
        ),patch.object(
            adapter,"_require_enrollment_if_configured",side_effect=_enrollment_ok
        ),patch.object(
            adapter,"_claim_before_production_write",
            return_value={"status":"rejected","reason":"missing_reservation","writes":0},
        ),patch.object(adapter,"executor_stop_active",return_value=False):
            self.assertFalse(adapter.production_service_write(
                config,"dns1",self.unit,"start","a"*64,
                {"ActiveState":"failed","InvocationID":self.old},ssh,
            ))
        ssh.assert_not_called()

    def test_service_write_requires_enrollment_database(self):
        """PR21-AUD-001: missing enrollment config denies production writes."""
        config={"device_fencing":"host-helper-v1","dependencies_declared_empty":True}
        ssh=Mock(return_value=(0,"applied"))
        with patch.object(adapter,"executor_stop_active",return_value=False):
            self.assertFalse(adapter.production_service_write(
                config,"dns1",self.unit,"start","a"*64,
                {"ActiveState":"failed","InvocationID":self.old},ssh,
            ))
        ssh.assert_not_called()

    def test_service_write_finalizes_after_applied(self):
        config={"device_fencing":"host-helper-v1"}
        ssh=Mock(return_value=(0,"applied"))
        claim={"status":"claimed","dispatch":"a"*64,"executor_id":"test-exec"}
        finalize=Mock(return_value={"status":"ok","outcome":"verified_automatic_repair"})
        with patch.object(adapter,"production_dispatch_token",return_value=9),patch.object(
            adapter,"_load_authorize_transport_write",return_value=lambda **kwargs:{"allowed":True,"reason":"ok"}
        ),patch.object(
            adapter,"_require_enrollment_if_configured",side_effect=_enrollment_ok
        ),patch.object(
            adapter,"_claim_before_production_write",return_value=claim
        ),patch.object(
            adapter,"_finalize_production_write",finalize
        ),patch.object(
            adapter,"_mark_claim_verifying",return_value={"status":"ok"},
        ),patch.object(adapter,"executor_stop_active",return_value=False):
            self.assertTrue(adapter.production_service_write(
                config,"dns1",self.unit,"start","a"*64,
                {"ActiveState":"failed","InvocationID":self.old},ssh,
                verify=lambda: {"ActiveState":"active","InvocationID":"inv-new"},
            ))
        finalize.assert_called_once()
        _args, kwargs = finalize.call_args
        self.assertEqual(_args[0], claim)
        self.assertEqual(kwargs.get("applied"), True)
        self.assertEqual(kwargs.get("fence_token"), 9)
        self.assertEqual(kwargs.get("dispatched"), True)
        self.assertEqual(kwargs.get("mutation", {}).get("outcome"), "confirmed_applied")
        self.assertIs(kwargs.get("independent_verified"), True)

    def test_service_write_applied_without_verify_is_not_success(self):
        """PR21 post-mutation: confirmed_applied alone must not return True."""
        config={"device_fencing":"host-helper-v1"}
        ssh=Mock(return_value=(0,"applied"))
        claim={"status":"claimed","dispatch":"a"*64,"executor_id":"test-exec"}
        finalize=Mock(return_value={"status":"ok","outcome":"ambiguous_mutation"})
        with patch.object(adapter,"production_dispatch_token",return_value=9),patch.object(
            adapter,"_load_authorize_transport_write",return_value=lambda **kwargs:{"allowed":True,"reason":"ok"}
        ),patch.object(
            adapter,"_require_enrollment_if_configured",side_effect=_enrollment_ok
        ),patch.object(
            adapter,"_claim_before_production_write",return_value=claim
        ),patch.object(
            adapter,"_finalize_production_write",finalize
        ),patch.object(
            adapter,"_mark_claim_verifying",return_value={"status":"ok"},
        ),patch.object(adapter,"executor_stop_active",return_value=False):
            self.assertFalse(adapter.production_service_write(
                config,"dns1",self.unit,"start","a"*64,
                {"ActiveState":"failed","InvocationID":self.old},ssh,
            ))
        finalize.assert_called_once()
        self.assertIs(finalize.call_args.kwargs.get("independent_verified"), False)

    def test_service_write_finalize_reject_after_apply_is_not_success(self):
        config={"device_fencing":"host-helper-v1"}
        # Write ack + optional post-write systemctl show (after-state journal).
        ssh=Mock(side_effect=[
            (0,"applied"),
            (0,"LoadState=loaded\nActiveState=active\nSubState=running\nInvocationID=inv-after"),
        ])
        claim={"status":"claimed","dispatch":"a"*64,"executor_id":"test-exec"}
        with patch.object(adapter,"production_dispatch_token",return_value=9),patch.object(
            adapter,"_load_authorize_transport_write",return_value=lambda **kwargs:{"allowed":True,"reason":"ok"}
        ),patch.object(
            adapter,"_require_enrollment_if_configured",side_effect=_enrollment_ok
        ),patch.object(
            adapter,"_claim_before_production_write",return_value=claim
        ),patch.object(
            adapter,"_finalize_production_write",return_value={"status":"rejected","reason":"finalize_cas_lost"}
        ),patch.object(adapter,"executor_stop_active",return_value=False):
            self.assertFalse(adapter.production_service_write(
                config,"dns1",self.unit,"start","a"*64,
                {"ActiveState":"failed","InvocationID":self.old},ssh,
            ))
        self.assertEqual(ssh.call_count, 2)
        self.assertIn("infraops-device-write", ssh.call_args_list[0].args[1])
        self.assertIn("systemctl show", ssh.call_args_list[1].args[1])

    def test_authority_evidence_never_fabricates_from_config_flags(self):
        """Phase XX: config booleans are not observation evidence."""
        management, dependency = adapter._authority_evidence(
            {"management_independent": True}, device="dns1"
        )
        self.assertIs(management.get("independent"), False)
        self.assertEqual(management.get("reason"), "management_probe_required")
        self.assertIs(dependency.get("ok"), False)
        self.assertEqual(dependency.get("reason"), "dependency_inventory_required")

    def test_authority_evidence_requires_real_probes(self):
        now = 1_700_000_000.0

        def probe(spec):
            return {
                "ok": True,
                "healthy": True,
                "independent": True,
                "observed": now,
                "source": "trusted_probe",
                "reachable": True,
                "ActiveState": "active",
                "State": "running",
                "Id": spec.get("container_id") or spec.get("endpoint"),
                "matched": True,
            }

        cfg = {
            "management": {
                "device": "dns1",
                "protocol": "systemd",
                "endpoint": "dns.service",
                "expected": {"ActiveState": "active"},
                "recovery_may_disrupt": False,
            },
            "dependencies": [
                {
                    "id": "peer-dns",
                    "device": "dns2",
                    "protocol": "tcp",
                    "endpoint": "127.0.0.1:5353",
                    "expected": {},
                }
            ],
            "authority_probe_runner": probe,
        }
        management, dependency = adapter._authority_evidence(cfg, device="dns1", now=now)
        self.assertIs(management.get("independent"), True)
        self.assertEqual(management.get("source"), "trusted_probe")
        self.assertIs(dependency.get("ok"), True)
        self.assertEqual(dependency.get("graph", {}).get("healthy"), 1)

        # Failed dependency blocks.
        def bad_probe(spec):
            if spec.get("id") == "peer-dns":
                return {"ok": False, "observed": now, "source": "trusted_probe"}
            return probe(spec)

        cfg["authority_probe_runner"] = bad_probe
        _management, dependency = adapter._authority_evidence(cfg, device="dns1", now=now)
        self.assertIs(dependency.get("ok"), False)

    def test_empty_dependencies_require_declared_empty(self):
        """PR21-AUD-003: empty list alone is not a trusted no-deps contract."""
        now = time.time()
        management, dependency = adapter._authority_evidence(
            {
                "management": {
                    "device": "app1",
                    "protocol": "systemd",
                    "endpoint": "app.service",
                    "expected": {"ActiveState": "active"},
                },
                "dependencies": [],
                "authority_probe_runner": lambda spec: {
                    "ok": True,
                    "observed": now,
                    "source": "local_reader",
                    "ActiveState": "active",
                    "Id": "app.service",
                },
            },
            device="app1",
            now=now,
        )
        self.assertIs(management.get("independent"), True)
        self.assertIs(dependency.get("ok"), False)
        self.assertEqual(dependency.get("reason"), "dependency_inventory_empty_undeclared")

        _m, declared = adapter._authority_evidence(
            {
                "management": {
                    "device": "app1",
                    "protocol": "systemd",
                    "endpoint": "app.service",
                    "expected": {"ActiveState": "active"},
                },
                "dependencies": [],
                "dependencies_declared_empty": True,
                "authority_probe_runner": lambda spec: {
                    "ok": True,
                    "observed": now,
                    "source": "local_reader",
                    "ActiveState": "active",
                    "Id": "app.service",
                },
            },
            device="app1",
            now=now,
        )
        self.assertIs(declared.get("ok"), True)

    def test_oversized_dependency_inventory_rejected(self):
        """PR21-AUD-004: silent [:64] truncate removed — dep 65 unhealthy denies authorization."""
        now = time.time()

        def probe(spec):
            if spec.get("id") == "dep-65":
                return {"ok": False, "observed": now, "source": "trusted_probe", "reachable": False}
            return {
                "ok": True,
                "healthy": True,
                "observed": now,
                "source": "trusted_probe",
                "reachable": True,
                "matched": True,
                "ActiveState": "active",
                "Id": spec.get("endpoint"),
            }

        inventory = [
            {"id": f"dep-{i}", "device": "peer", "protocol": "tcp", "endpoint": f"127.0.0.1:{10000+i}"}
            for i in range(1, 66)
        ]
        _management, dependency = adapter._authority_evidence(
            {
                "management": {
                    "device": "app1",
                    "protocol": "systemd",
                    "endpoint": "app.service",
                    "expected": {"ActiveState": "active"},
                },
                "dependencies": inventory,
                "authority_probe_runner": probe,
            },
            device="app1",
            now=now,
        )
        self.assertIs(dependency.get("ok"), False)
        self.assertEqual(dependency.get("reason"), "dependency_inventory_oversized")

    def test_tcp_management_requires_management_plane(self):
        """Management independence is not bare TCP reachability."""
        now = time.time()

        def probe(spec):
            return {
                "ok": True,
                "reachable": True,
                "observed": now,
                "source": "trusted_probe",
                "matched": True,
                "device_identity": "ccr2004",
            }

        bare = {
            "management": {
                "device": "ccr2004",
                "protocol": "tcp",
                "endpoint": "192.168.7.1:22",
            },
            "dependencies": [],
            "dependencies_declared_empty": True,
            "authority_probe_runner": probe,
        }
        management, _dep = adapter._authority_evidence(bare, device="ccr2004", now=now)
        self.assertIs(management.get("independent"), False)
        self.assertEqual(management.get("reason"), "management_plane_evidence_required")

        plane = {
            **bare,
            "management": {
                **bare["management"],
                "management_plane": True,
                "expected_identity": "ccr2004",
            },
        }
        management, _dep = adapter._authority_evidence(plane, device="ccr2004", now=now)
        self.assertIs(management.get("independent"), True)

    def test_docker_write_requires_observed_before_state(self):
        claim = {"status": "claimed", "dispatch": "b" * 64, "executor_id": "test-exec"}
        observed = {
            "Id": "c" * 64,
            "State": "exited",
            "StartedAt": "2020-01-01T00:00:00Z",
            "RestartPolicy": "unless-stopped",
            "Health": "none",
            "Name": "loki",
        }
        with patch.object(adapter, "production_dispatch_token", return_value=9), patch.object(
            adapter,
            "_load_authorize_transport_write",
            return_value=lambda **kwargs: {"allowed": True, "reason": "ok"},
        ), patch.object(
            adapter, "_require_enrollment_if_configured", side_effect=_enrollment_ok
        ), patch.object(
            adapter, "_claim_before_production_write", return_value=claim
        ), patch.object(
            adapter, "_finalize_production_write",
            return_value={"status": "ok", "outcome": "verified_automatic_repair"},
        ), patch.object(
            adapter, "_mark_claim_verifying", return_value={"status": "ok"},
        ), patch.object(
            adapter, "executor_stop_active", return_value=False
        ), patch.object(
            adapter, "_authority_evidence", return_value=(
                {"independent": True, "observed": time.time(), "source": "local_reader", "device": "loki"},
                {"ok": True, "observed": time.time(), "source": "local_reader", "device": "loki"},
            )
        ), patch.object(
            adapter.subprocess, "run",
            side_effect=lambda *a, **k: (
                observed.__setitem__("State", "running"),
                type("R", (), {"returncode": 0, "stdout": "applied\n"})(),
            )[1],
        ):
            ok = adapter.production_docker_write(
                "loki", "c" * 64, "b" * 64, config={"dependencies_declared_empty": True, "dependencies": []}, observe=lambda _i: dict(observed)
            )
            self.assertTrue(ok)
            # Already running is not applicable for start.
            observed_running = {**observed, "State": "running"}
            self.assertFalse(
                adapter.production_docker_write(
                    "loki",
                    "c" * 64,
                    "b" * 64,
                    config={"dependencies_declared_empty": True, "dependencies": []},
                    observe=lambda _i: observed_running,
                )
            )
    def test_unenrolled_service_never_calls_ssh(self):
        ssh=Mock()
        self.assertFalse(adapter.production_service_write({},"dns1",self.unit,"start","a"*64,{"ActiveState":"failed","InvocationID":self.old},ssh))
        ssh.assert_not_called()
    def test_docker_fixed_identity_and_no_replay(self):
        _require_helper()
        ident="c"*64
        policy={"docker":{ident:["start"]}}
        calls=[]
        def run(argv):
            if argv[1]=="inspect":
                return ident+(":running" if calls else ":exited")
            calls.append(argv)
            return ""
        self.assertEqual(helper.execute(self.db,policy,"docker",ident,"start",1,"a"*64,ident+":exited",run=run),"applied")
        self.assertEqual(helper.execute(self.db,policy,"docker",ident,"start",1,"a"*64,ident+":exited",run=run),"duplicate")
        self.assertEqual(calls,[["/usr/bin/docker","start","--",ident]])


    def test_all_maintenance_transports_and_duplicate_protection(self):
        _require_helper()
        for i,kind in enumerate(("plex","fibaro","wan","certificate"),1):
            with self.subTest(kind=kind):
                resource="test-resource"
                executable=helper.MAINTENANCE_HELPERS[kind]
                policy={kind:{resource:["apply"]}}
                calls=[]
                def run(argv):
                    self.assertEqual(argv[0],executable)
                    self.assertEqual(argv[2],resource)
                    if argv[1]=="status":
                        return "ready"
                    calls.append(argv)
                    return "applied"
                def ssh(config,command):
                    prefix,k,t,a,token,d,e=command.split()[2:]
                    self.assertEqual(prefix,"/usr/local/sbin/infraops-device-write")
                    result=helper.execute(self.db,policy,k,t,a,int(token),d,e,run=run)
                    return (0 if result=="applied" else 1,result)
                config={"device_fencing":"host-helper-v1"}
                dispatch=format(i,"064x")
                claim={"status":"claimed","dispatch":dispatch,"executor_id":"test-exec"}
                with patch.object(adapter,"production_dispatch_token",return_value=i),patch.object(
                    adapter,"_load_authorize_transport_write",return_value=lambda **kwargs:{"allowed":True,"reason":"ok"}
                ),patch.object(
                    adapter,"_require_enrollment_if_configured",side_effect=_enrollment_ok
                ),patch.object(
                    adapter,"_claim_before_production_write",return_value=claim
                ),patch.object(
                    adapter,"_finalize_production_write",
                    return_value={"status":"ok","outcome":"ambiguous_mutation"},
                ),patch.object(
                    adapter,"_mark_claim_verifying",return_value={"status":"ok"},
                ),patch.object(adapter,"executor_stop_active",return_value=False):
                    # Maintenance has no independent verifier — applied ≠ verified success.
                    self.assertFalse(adapter.production_maintenance_write(config,"host",kind,resource,dispatch,ssh))
                    self.assertFalse(adapter.production_maintenance_write(config,"host",kind,resource,dispatch,ssh))
                self.assertEqual(calls,[[executable,"apply",resource]])

    def test_maintenance_unconfirmed_result_quarantines(self):
        _require_helper()
        resource="test"
        policy={"plex":{resource:["apply"]}}
        run=Mock(side_effect=["ready","ready","unknown"])
        self.assertEqual(helper.execute(self.db,policy,"plex",resource,"apply",1,"a"*64,"ready",run=run),"uncertain")
        self.assertEqual(helper.execute(self.db,policy,"plex",resource,"apply",2,"b"*64,"ready",run=run),"blocked")
        self.assertEqual(run.call_count,3)

    def test_maintenance_unenrolled_or_invalid_never_executes(self):
        ssh=Mock()
        self.assertFalse(adapter.production_maintenance_write({},"host","plex","test","a"*64,ssh))
        self.assertFalse(adapter.production_maintenance_write({"device_fencing":"host-helper-v1"},"host","wan","-option","a"*64,ssh))
        ssh.assert_not_called()


    def test_docker_cli_success_without_running_state_quarantines(self):
        _require_helper()
        ident="c"*64
        policy={"docker":{ident:["start"]}}
        run=Mock(side_effect=[ident+":exited",ident+":exited","",ident+":exited"])
        args=(self.db,policy,"docker",ident,"start")
        self.assertEqual(helper.execute(*args,1,"a"*64,ident+":exited",run=run),"uncertain")
        self.assertEqual(helper.execute(*args,2,"b"*64,ident+":exited",run=run),"blocked")
        self.assertEqual(run.call_count,4)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT status FROM host_writes").fetchone(),("applying",))

    def test_systemd_same_invocation_after_start_quarantines(self):
        def run(argv):
            if argv[1]=="show":
                state,invocation=self.state.split(":")
                return "ActiveState="+state+"\nInvocationID="+invocation
            self.calls.append(argv)
            self.state="active:"+self.old
            return ""
        self.assertEqual(self.execute(run=run),"uncertain")
        self.assertEqual(self.execute(2,"b"*64,run=run),"blocked")
        self.assertEqual(len(self.calls),1)
