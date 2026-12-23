"""Disposable compose-lab adapters for JARVIS self-healing.

The lab runner injects failures. These adapters let JARVIS observe and
issue authorized sandbox remediations against allowlisted lab services
only. Command success is never recovery evidence. Physical writes stay
false. Production inventory, NUC, Exact, auth bind, and executor are
out of scope.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from resolver.infrastructure.adapters.self_healing_disposable import COLLECTOR_SOURCE

ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILE = ROOT / "lab" / "docker-compose.yml"
PROJECT = os.environ.get("INFRAOPS_LAB_PROJECT", "infraops-isolated-lab")

LAB_SERVICES = frozenset(
    {
        "dns",
        "redis",
        "http-a",
        "http-b",
        "http-dep",
        "loki",
        "prometheus",
        "grafana",
        "toxiproxy",
        "loss-proxy",
        "probe",
        "netem",
    }
)

SUBJECT_SERVICE = {
    "http-a": "http-a",
    "http-b": "http-b",
    "http-dep": "http-dep",
    "redis": "redis",
    "dns": "dns",
    "prometheus": "prometheus",
    "toxiproxy": "toxiproxy",
    "loss-proxy": "loss-proxy",
}


def docker_available() -> tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker_cli_missing"
    try:
        info = subprocess.run(
            ["docker", "info"],
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        compose = subprocess.run(
            ["docker", "compose", "version"],
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False, "docker_daemon_unavailable"
    if info.returncode != 0:
        return False, "docker_daemon_unavailable"
    if compose.returncode != 0:
        return False, "docker_compose_unavailable"
    return True, "ok"


class LabComposeControl:
    """Allowlisted docker compose control for the isolated lab project."""

    def __init__(self, *, compose_file: Path | None = None, project: str = PROJECT):
        self.compose_file = Path(compose_file or COMPOSE_FILE)
        self.project = project

    def _run(self, args: list[str], *, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            args,
            cwd=str(ROOT),
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )

    def compose(self, *args: str, timeout: float = 90.0) -> subprocess.CompletedProcess[str]:
        return self._run(
            ["docker", "compose", "-f", str(self.compose_file), "-p", self.project, *args],
            timeout=timeout,
        )

    def require_lab_service(self, service: str) -> str:
        name = str(service or "").strip()
        if name not in LAB_SERVICES:
            raise ValueError(f"lab_service_not_allowlisted:{name}")
        return name

    def observe(self, *obs_args: str) -> dict[str, Any]:
        result = self.compose(
            "exec", "-T", "probe", "python", "-B", "/lab/observe.py", *obs_args, timeout=30
        )
        if result.returncode != 0:
            return {
                "source": "http_observe",
                "observed_by": "independent_observer",
                "healthy": False,
                "used_remediator_exit_code": False,
                "error": "observer_exec_failed",
                "stderr": (result.stderr or "")[-300:],
            }
        try:
            payload = json.loads(result.stdout.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            return {
                "source": "http_observe",
                "observed_by": "independent_observer",
                "healthy": False,
                "used_remediator_exit_code": False,
                "error": "observer_invalid_json",
            }
        if isinstance(payload, dict):
            payload["used_remediator_exit_code"] = False
            return payload
        return {
            "source": "http_observe",
            "observed_by": "independent_observer",
            "healthy": False,
            "used_remediator_exit_code": False,
            "error": "observer_invalid_payload",
        }

    def inspect_running(self, service: str) -> dict[str, Any]:
        service = self.require_lab_service(service)
        cid = self.compose("ps", "-q", service).stdout.strip()
        if not cid:
            return {
                "source": "container_inspect",
                "observed_by": "independent_observer",
                "healthy": False,
                "running": False,
                "used_remediator_exit_code": False,
                "service": service,
            }
        info = self._run(
            ["docker", "inspect", "-f", "{{.State.Running}} {{.State.Status}}", cid],
            timeout=15,
        )
        running = info.stdout.strip().startswith("true")
        return {
            "source": "container_inspect",
            "observed_by": "independent_observer",
            "healthy": running,
            "running": running,
            "status": info.stdout.strip(),
            "used_remediator_exit_code": False,
            "service": service,
        }

    def start_service(self, service: str) -> dict[str, Any]:
        service = self.require_lab_service(service)
        started = self.compose("start", service)
        return {
            "command_ok": started.returncode == 0,
            "exit_code": started.returncode,
            "service": service,
            "action": "start",
            "command_is_not_recovery": True,
            "physical_writes": False,
            "stderr": (started.stderr or "")[-200:],
        }

    def recreate_netem(self) -> None:
        self.compose("up", "-d", "--force-recreate", "--no-deps", "netem")

    def clear_latency(self) -> dict[str, Any]:
        script = (
            "import urllib.request;"
            "req=urllib.request.Request('http://toxiproxy:8474/proxies/http-a/toxics/latency', method='DELETE');\n"
            "print(urllib.request.urlopen(req, timeout=3).status)"
        )
        result = self.compose("exec", "-T", "probe", "python", "-B", "-c", script)
        # 404 means toxic already absent — command completed, still not recovery.
        command_ok = result.returncode == 0 or "404" in (result.stderr or "")
        return {
            "command_ok": command_ok,
            "exit_code": result.returncode,
            "action": "clear_latency",
            "command_is_not_recovery": True,
            "physical_writes": False,
        }

    def set_loss_ratio(self, ratio: float) -> dict[str, Any]:
        script = (
            "import json,urllib.request;"
            f"req=urllib.request.Request('http://loss-proxy:18083/',"
            f"data=json.dumps({{'ratio':{float(ratio)}}}).encode(),method='POST',"
            "headers={'Content-Type':'application/json'});"
            "print(urllib.request.urlopen(req, timeout=3).read().decode())"
        )
        result = self.compose("exec", "-T", "probe", "python", "-B", "-c", script)
        return {
            "command_ok": result.returncode == 0,
            "exit_code": result.returncode,
            "action": "set_loss_ratio",
            "ratio": float(ratio),
            "command_is_not_recovery": True,
            "physical_writes": False,
        }


class LabMonitor:
    """Collects live lab telemetry into heal observations. Never invents health."""

    def __init__(self, control: LabComposeControl):
        self._control = control

    def snapshot(self, subject: str) -> dict[str, Any]:
        subject = str(subject)
        observed_at = time.time()
        evidence: dict[str, Any] = {"subject": subject, "observed_at": observed_at, "invented_data": False}
        if subject in {"http-a", "http-b", "http-dep"}:
            http = self._control.observe("http", "--url", f"http://{subject}:8080/observe")
            inspect = self._control.inspect_running(subject)
            evidence["http"] = http
            evidence["inspect"] = inspect
            healthy = http.get("healthy") is True and inspect.get("running") is True
            status = "healthy" if healthy else ("unreachable" if inspect.get("running") is not True else "unhealthy")
            source = "lab_http_monitor"
            symptoms = () if healthy else ("service_unavailable",)
            if subject == "http-dep":
                redis = self._control.observe("redis", "--host", "redis")
                evidence["redis"] = redis
                if redis.get("healthy") is not True:
                    healthy = False
                    status = "unhealthy"
                    symptoms = ("dependency_outage", "redis")
        elif subject == "dns":
            udp = self._control.observe("dns", "--server", "dns", "--name", "app.lab.infraops.local", "--transport", "udp")
            tcp = self._control.observe("dns", "--server", "dns", "--name", "app.lab.infraops.local", "--transport", "tcp")
            evidence["udp"] = udp
            evidence["tcp"] = tcp
            healthy = udp.get("healthy") is True and tcp.get("healthy") is True
            status = "healthy" if healthy else "failed"
            source = "lab_dns_monitor"
            symptoms = () if healthy else ("dns_failure",)
        elif subject == "prometheus":
            ready = self._control.observe("prometheus-ready", "--url", "http://prometheus:9090")
            evidence["prometheus"] = ready
            healthy = ready.get("healthy") is True
            status = "healthy" if healthy else "down"
            source = "lab_prometheus_monitor"
            symptoms = () if healthy else ("monitoring_outage", "control_plane")
        elif subject == "toxiproxy":
            rtt = self._control.observe("rtt", "--url", "http://toxiproxy:18080/observe", "--samples", "5")
            evidence["rtt"] = rtt
            median = float(rtt.get("median_rtt_ms") or 0.0)
            healthy = rtt.get("healthy") is True and median < 300.0
            status = "healthy" if healthy else "degraded"
            source = "lab_network_monitor"
            symptoms = () if healthy else ("network_latency", "network")
            evidence["median_rtt_ms"] = median
        elif subject == "loss-proxy":
            packet = self._control.observe("packet", "--url", "http://loss-proxy:18082/observe", "--samples", "8")
            evidence["packet"] = packet
            healthy = packet.get("healthy") is True
            status = "healthy" if healthy else "degraded"
            source = "lab_network_monitor"
            symptoms = () if healthy else ("packet_loss", "network")
        elif subject == "redis":
            redis = self._control.observe("redis", "--host", "redis")
            evidence["redis"] = redis
            healthy = redis.get("healthy") is True
            status = "healthy" if healthy else "down"
            source = "lab_redis_monitor"
            symptoms = () if healthy else ("dependency_outage",)
        else:
            return {
                "subject": subject,
                "status": "unknown",
                "healthy": False,
                "source": "lab_monitor",
                "symptoms": ("unrecognized_subject",),
                "evidence": evidence,
                "observed_at": observed_at,
                "missing_evidence": True,
                "fabricated": False,
            }
        missing = any(
            isinstance(value, Mapping) and value.get("error")
            for value in evidence.values()
            if isinstance(value, Mapping)
        ) and not healthy
        return {
            "subject": subject,
            "status": status,
            "healthy": healthy,
            "source": source,
            "symptoms": symptoms,
            "evidence": evidence,
            "observed_at": observed_at,
            "missing_evidence": bool(missing and not healthy and status == "unknown"),
            "fabricated": False,
        }


class LabHealRemediator:
    """Authorized sandbox remediator for allowlisted disposable lab subjects."""

    def __init__(
        self,
        control: LabComposeControl,
        *,
        mode: str = "recover",
        fail_restore: bool = False,
    ):
        self._control = control
        self.mode = mode
        self.fail_restore = fail_restore
        self.attempts = 0
        self.history: list[dict[str, Any]] = []

    def remediate(self, *, plan_id: str, subject: str) -> Mapping[str, object]:
        self.attempts += 1
        if self.mode == "noop":
            result = {
                "command_ok": True,
                "reason": "noop_remediator_command_issued",
                "plan_id": plan_id,
                "subject": subject,
                "physical_writes": False,
                "fabricated": False,
                "command_is_not_recovery": True,
                "attempt": self.attempts,
            }
            self.history.append(dict(result))
            return result
        if self.mode == "fail":
            result = {
                "command_ok": False,
                "reason": "forced_remediation_failure",
                "plan_id": plan_id,
                "subject": subject,
                "physical_writes": False,
                "fabricated": False,
                "command_is_not_recovery": True,
                "attempt": self.attempts,
            }
            self.history.append(dict(result))
            return result
        command: dict[str, Any]
        if subject in {"http-a", "http-b", "http-dep", "dns", "redis", "prometheus"}:
            command = self._control.start_service(SUBJECT_SERVICE[subject])
            if subject == "http-a":
                self._control.recreate_netem()
        elif subject == "toxiproxy":
            command = self._control.clear_latency()
        elif subject == "loss-proxy":
            command = self._control.set_loss_ratio(0.0)
        else:
            command = {
                "command_ok": False,
                "reason": f"unsupported_lab_subject:{subject}",
                "physical_writes": False,
            }
        result = {
            "command_ok": bool(command.get("command_ok")),
            "reason": "lab_recover_command_issued",
            "plan_id": plan_id,
            "subject": subject,
            "command": command,
            "physical_writes": False,
            "fabricated": False,
            "command_is_not_recovery": True,
            "attempt": self.attempts,
        }
        self.history.append(dict(result))
        return result

    def restore_pre_state(self, *, plan_id: str, subject: str) -> Mapping[str, object]:
        if self.fail_restore:
            return {
                "restored": False,
                "reason": "rollback_command_failed",
                "plan_id": plan_id,
                "subject": subject,
                "physical_writes": False,
            }
        # Failed verification: leave injected failure in place so independent
        # observation can confirm the resource is still unrecovered. Sandbox
        # store restore is bookkeeping; this remediator does not claim heal.
        return {
            "restored": True,
            "reason": "pre_state_left_failed_pending_independent_observation",
            "plan_id": plan_id,
            "subject": subject,
            "physical_writes": False,
        }


class LabLiveHealProbeCollector:
    """Verifier-owned collector. Obtains live lab observations itself."""

    def __init__(self, control: LabComposeControl, monitor: LabMonitor | None = None):
        self._control = control
        self._monitor = monitor or LabMonitor(control)

    def collect(
        self,
        *,
        plan_id: str,
        subject: str,
        expected_probes: Sequence[str],
    ) -> Mapping[str, object]:
        snap = self._monitor.snapshot(subject)
        evidence = snap.get("evidence") if isinstance(snap.get("evidence"), Mapping) else {}
        observed: dict[str, object] = {}
        reachable = snap.get("status") != "unknown"
        if subject in {"http-a", "http-b", "http-dep"}:
            http = evidence.get("http") if isinstance(evidence.get("http"), Mapping) else {}
            inspect = evidence.get("inspect") if isinstance(evidence.get("inspect"), Mapping) else {}
            reachable = http.get("error") != "observer_exec_failed"
            body = http.get("body")
            identity_ok = (
                isinstance(body, Mapping)
                and body.get("service_id") == subject
                and body.get("acceptance_scope") == "isolated_lab"
                and http.get("url") == f"http://{subject}:8080/observe"
                and inspect.get("service") == subject
            )
            observed["http_health"] = "ok" if identity_ok and http.get("healthy") is True else "failed"
            observed["container_running"] = "ok" if inspect.get("running") is True else "failed"
            observed["process_active"] = (
                "ok" if inspect.get("running") is True and http.get("healthy") is True else "failed"
            )
            if subject == "http-dep":
                redis = evidence.get("redis") if isinstance(evidence.get("redis"), Mapping) else {}
                observed["redis_ready"] = "ok" if redis.get("healthy") is True else "failed"
        elif subject == "dns":
            udp = evidence.get("udp") if isinstance(evidence.get("udp"), Mapping) else {}
            tcp = evidence.get("tcp") if isinstance(evidence.get("tcp"), Mapping) else {}
            reachable = udp.get("error") != "observer_exec_failed"
            observed["dns_resolve"] = "ok" if udp.get("healthy") is True and tcp.get("healthy") is True else "failed"
        elif subject == "prometheus":
            prom = evidence.get("prometheus") if isinstance(evidence.get("prometheus"), Mapping) else {}
            reachable = prom.get("error") != "observer_exec_failed"
            observed["prometheus_ready"] = "ok" if prom.get("healthy") is True else "failed"
        elif subject == "toxiproxy":
            rtt = evidence.get("rtt") if isinstance(evidence.get("rtt"), Mapping) else {}
            reachable = rtt.get("error") != "observer_exec_failed"
            median = float(rtt.get("median_rtt_ms") or 0.0)
            observed["rtt_ok"] = "ok" if rtt.get("healthy") is True and median < 300.0 else "failed"
            observed["http_health"] = "ok" if rtt.get("healthy") is True else "failed"
        elif subject == "loss-proxy":
            packet = evidence.get("packet") if isinstance(evidence.get("packet"), Mapping) else {}
            reachable = packet.get("error") != "observer_exec_failed"
            observed["packet_ok"] = "ok" if packet.get("healthy") is True else "failed"
        elif subject == "redis":
            redis = evidence.get("redis") if isinstance(evidence.get("redis"), Mapping) else {}
            reachable = redis.get("error") != "observer_exec_failed"
            observed["redis_ready"] = "ok" if redis.get("healthy") is True else "failed"
        else:
            reachable = False
        missing = [probe for probe in expected_probes if probe not in observed]
        return {
            "source": COLLECTOR_SOURCE,
            "reachable": bool(reachable) and not missing,
            "observed": observed,
            "plan_id": plan_id,
            "subject": subject,
            "expected_probes": list(expected_probes),
            "reason": "live_probe_observed" if reachable and not missing else "live_probe_evidence_not_obtained",
            "fabricated": False,
            "command_ok_ignored": True,
            "snapshot_status": snap.get("status"),
        }


class LabIndependentObserver:
    """Second-source observer used by verification. Does not mint live flags."""

    def __init__(self, collector: LabLiveHealProbeCollector):
        self._collector = collector

    def observe(
        self,
        *,
        plan_id: str,
        subject: str,
        expected_probes: Sequence[str],
    ) -> Mapping[str, object]:
        collected = self._collector.collect(
            plan_id=plan_id,
            subject=subject,
            expected_probes=expected_probes,
        )
        return {
            "source": "lab_independent_observer",
            "observed": dict(collected.get("observed") or {}),
            "plan_id": plan_id,
            "subject": subject,
            "expected_probes": list(expected_probes),
            "fabricated": False,
            "reason": collected.get("reason"),
        }


PROBES_BY_SUBJECT: dict[str, tuple[str, ...]] = {
    "http-a": ("http_health", "container_running", "process_active"),
    "http-b": ("http_health", "container_running", "process_active"),
    "http-dep": ("http_health", "redis_ready"),
    "dns": ("dns_resolve",),
    "prometheus": ("prometheus_ready",),
    "toxiproxy": ("rtt_ok",),
    "loss-proxy": ("packet_ok",),
    "redis": ("redis_ready",),
}


def wait_until(predicate, timeout: float = 25.0, interval: float = 0.5) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False
