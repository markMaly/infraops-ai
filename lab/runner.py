#!/usr/bin/env python3
"""Run isolated-lab failure scenarios against the Compose stack.

Recovery is accepted only from independent observation. Remediator exit codes
are recorded and ignored as proof of recovery. Results are isolated-lab only.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.gates import (  # noqa: E402
    latency_near_baseline,
    monitoring_scrape_recovered,
    packet_loss_in_intended_band,
)
from lab.honesty import (  # noqa: E402
    ACCEPTANCE_SCOPE,
    LAB_FAIL,
    LAB_PASS,
    NOT_EXECUTED,
    PRODUCTION_GO,
    UNAVAILABLE,
    assert_honest_report,
    recovery_verified,
)

COMPOSE_FILE = ROOT / "lab" / "docker-compose.yml"
PROJECT = "infraops-isolated-lab"
SCENARIO_IDS = (
    "service_unavailable",
    "container_crash",
    "dns_failure",
    "network_latency",
    "packet_loss",
    "dependency_outage",
    "monitoring_outage",
    "failed_remediation",
    "recovery_verification",
    "repeated_incident_detection",
)


class LabError(RuntimeError):
    pass


def _run(args: list[str], timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=str(ROOT),
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def docker_available() -> tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker_cli_missing"
    info = _run(["docker", "info"], timeout=20)
    if info.returncode != 0:
        return False, "docker_daemon_unavailable"
    compose = _run(["docker", "compose", "version"], timeout=20)
    if compose.returncode != 0:
        return False, "docker_compose_unavailable"
    return True, "ok"


def compose(*args: str, timeout: float = 90.0) -> subprocess.CompletedProcess[str]:
    return _run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "-p", PROJECT, *args],
        timeout=timeout,
    )


def compose_ok(*args: str, timeout: float = 90.0) -> str:
    result = compose(*args, timeout=timeout)
    if result.returncode != 0:
        raise LabError(
            f"compose {' '.join(args)} failed rc={result.returncode}: "
            f"{(result.stderr or result.stdout)[-800:]}"
        )
    return result.stdout


def observe(*obs_args: str) -> dict[str, Any]:
    result = compose("exec", "-T", "probe", "python", "-B", "/lab/observe.py", *obs_args, timeout=30)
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
        return json.loads(result.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        return {
            "source": "http_observe",
            "observed_by": "independent_observer",
            "healthy": False,
            "used_remediator_exit_code": False,
            "error": "observer_invalid_json",
            "stdout": (result.stdout or "")[-300:],
        }


def inspect_running(service: str) -> dict[str, Any]:
    cid = compose("ps", "-q", service).stdout.strip()
    if not cid:
        return {
            "source": "container_inspect",
            "observed_by": "independent_observer",
            "healthy": False,
            "used_remediator_exit_code": False,
            "running": False,
            "service": service,
        }
    info = _run(["docker", "inspect", "-f", "{{.State.Running}} {{.State.Status}}", cid], timeout=15)
    running = info.stdout.strip().startswith("true")
    return {
        "source": "container_inspect",
        "observed_by": "independent_observer",
        "healthy": running,
        "used_remediator_exit_code": False,
        "running": running,
        "status": info.stdout.strip(),
        "service": service,
    }


def wait_for(predicate: Callable[[], bool], timeout: float = 30.0, interval: float = 0.5) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def http_healthy(host: str) -> dict[str, Any]:
    return observe("http", "--url", f"http://{host}:8080/observe")


def restore_baseline() -> None:
    compose(
        "start",
        "dns",
        "redis",
        "loki",
        "prometheus",
        "grafana",
        "http-a",
        "http-b",
        "http-dep",
        "toxiproxy",
        "loss-proxy",
        "probe",
    )
    compose("up", "-d", "--force-recreate", "--no-deps", "netem")
    compose("exec", "-T", "netem", "tc", "qdisc", "del", "dev", "eth0", "root")
    compose(
        "exec",
        "-T",
        "probe",
        "python",
        "-B",
        "-c",
        "import json,urllib.request;"
        "req=urllib.request.Request('http://loss-proxy:18083/',"
        "data=json.dumps({'ratio':0.0}).encode(),method='POST',"
        "headers={'Content-Type':'application/json'});"
        "urllib.request.urlopen(req, timeout=3).read()",
    )
    compose(
        "exec",
        "-T",
        "probe",
        "python",
        "-B",
        "-c",
        "import urllib.request;\n"
        "req=urllib.request.Request('http://toxiproxy:8474/reset', method='POST');\n"
        "urllib.request.urlopen(req, timeout=3).read()\n",
    )
    wait_for(lambda: http_healthy("http-a").get("healthy") is True, timeout=25)
    wait_for(lambda: http_healthy("http-b").get("healthy") is True, timeout=25)
    wait_for(lambda: http_healthy("http-dep").get("healthy") is True, timeout=25)
    wait_for(
        lambda: observe("dns", "--server", "dns", "--name", "app.lab.infraops.local").get("healthy") is True,
        timeout=20,
    )


def scenario_row(
    scenario_id: str,
    *,
    passed: bool,
    detection: dict[str, Any],
    recovery: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    row = {
        "id": scenario_id,
        "result": LAB_PASS if passed else LAB_FAIL,
        "executed": True,
        "detection": detection,
        "recovery": recovery or {"claimed": False},
        "acceptance_scope": ACCEPTANCE_SCOPE,
        "production_go": PRODUCTION_GO,
        "production_pass": False,
    }
    if extra:
        row.update(extra)
    return row


def run_service_unavailable() -> dict[str, Any]:
    before = http_healthy("http-b")
    stop = compose("stop", "http-b")
    down = wait_for(lambda: http_healthy("http-b").get("healthy") is not True, timeout=15)
    detected = http_healthy("http-b")
    start = compose("start", "http-b")
    recovered_obs = None

    def _up() -> bool:
        nonlocal recovered_obs
        recovered_obs = http_healthy("http-b")
        return recovered_obs.get("healthy") is True

    recovered = wait_for(_up, timeout=20)
    remediator_only = recovery_verified(
        {
            "source": "http_observe",
            "observed_by": "remediator",
            "healthy": True,
            "used_remediator_exit_code": True,
        }
    )
    passed = (
        before.get("healthy") is True
        and stop.returncode == 0
        and down
        and detected.get("healthy") is not True
        and start.returncode == 0
        and recovered
        and recovery_verified(recovered_obs)
        and remediator_only is False
    )
    return scenario_row(
        "service_unavailable",
        passed=passed,
        detection=detected,
        recovery={
            "claimed": bool(recovered and recovery_verified(recovered_obs)),
            "observation": recovered_obs,
            "based_on_remediator_exit_code": False,
            "remediator_exit_code": start.returncode,
        },
    )


def run_container_crash() -> dict[str, Any]:
    before = inspect_running("http-a")
    kill = compose("kill", "http-a")
    crashed = wait_for(lambda: inspect_running("http-a").get("running") is False, timeout=15)
    detected = inspect_running("http-a")
    http_down = http_healthy("http-a")
    start = compose("start", "http-a")
    compose("up", "-d", "--force-recreate", "--no-deps", "netem")
    recovered_obs = None

    def _up() -> bool:
        nonlocal recovered_obs
        recovered_obs = http_healthy("http-a")
        return recovered_obs.get("healthy") is True

    recovered = wait_for(_up, timeout=25)
    passed = (
        before.get("running") is True
        and kill.returncode == 0
        and crashed
        and detected.get("running") is False
        and http_down.get("healthy") is not True
        and start.returncode == 0
        and recovered
        and recovery_verified(recovered_obs)
    )
    return scenario_row(
        "container_crash",
        passed=passed,
        detection={"inspect": detected, "http": http_down},
        recovery={
            "claimed": bool(recovered and recovery_verified(recovered_obs)),
            "observation": recovered_obs,
            "based_on_remediator_exit_code": False,
            "remediator_exit_code": start.returncode,
        },
    )


def run_dns_failure() -> dict[str, Any]:
    before_udp = observe("dns", "--server", "dns", "--name", "app.lab.infraops.local", "--transport", "udp")
    before_tcp = observe("dns", "--server", "dns", "--name", "app.lab.infraops.local", "--transport", "tcp")
    stop = compose("stop", "dns")
    failed = wait_for(
        lambda: observe("dns", "--server", "dns", "--name", "app.lab.infraops.local").get("healthy") is not True,
        timeout=15,
    )
    detected_udp = observe("dns", "--server", "dns", "--name", "app.lab.infraops.local", "--transport", "udp")
    detected_tcp = observe("dns", "--server", "dns", "--name", "app.lab.infraops.local", "--transport", "tcp")
    start = compose("start", "dns")
    recovered_udp = None
    recovered_tcp = None

    def _dns_up() -> bool:
        nonlocal recovered_udp, recovered_tcp
        recovered_udp = observe("dns", "--server", "dns", "--name", "app.lab.infraops.local", "--transport", "udp")
        recovered_tcp = observe("dns", "--server", "dns", "--name", "app.lab.infraops.local", "--transport", "tcp")
        return recovered_udp.get("healthy") is True and recovered_tcp.get("healthy") is True

    recovered = wait_for(_dns_up, timeout=20)
    expected = ["10.90.0.20"]
    passed = (
        before_udp.get("answers") == expected
        and before_tcp.get("answers") == expected
        and stop.returncode == 0
        and failed
        and detected_udp.get("healthy") is not True
        and detected_tcp.get("healthy") is not True
        and start.returncode == 0
        and recovered
        and recovery_verified(recovered_udp)
        and recovery_verified(recovered_tcp)
        and recovered_udp.get("answers") == expected
    )
    return scenario_row(
        "dns_failure",
        passed=passed,
        detection={"udp": detected_udp, "tcp": detected_tcp},
        recovery={
            "claimed": bool(recovered),
            "observation": recovered_udp,
            "tcp_observation": recovered_tcp,
            "based_on_remediator_exit_code": False,
            "remediator_exit_code": start.returncode,
        },
    )


def _toxiproxy_latency(enable: bool) -> subprocess.CompletedProcess[str]:
    if enable:
        script = (
            "import json,urllib.request;"
            "payload=json.dumps({'name':'latency','type':'latency','stream':'downstream',"
            "'toxicity':1.0,'attributes':{'latency':400,'jitter':0}}).encode();"
            "req=urllib.request.Request('http://toxiproxy:8474/proxies/http-a/toxics',"
            "data=payload,method='POST',headers={'Content-Type':'application/json'});"
            "print(urllib.request.urlopen(req, timeout=3).read().decode())"
        )
    else:
        script = (
            "import urllib.request;"
            "req=urllib.request.Request('http://toxiproxy:8474/proxies/http-a/toxics/latency', method='DELETE');\n"
            "print(urllib.request.urlopen(req, timeout=3).status)"
        )
    return compose("exec", "-T", "probe", "python", "-B", "-c", script)


def run_network_latency() -> dict[str, Any]:
    baseline = observe("rtt", "--url", "http://toxiproxy:18080/observe", "--samples", "5")
    added = _toxiproxy_latency(True)
    delayed = observe("rtt", "--url", "http://toxiproxy:18080/observe", "--samples", "5")
    removed = _toxiproxy_latency(False)
    restored = None

    def _near_baseline() -> bool:
        nonlocal restored
        restored = observe("rtt", "--url", "http://toxiproxy:18080/observe", "--samples", "5")
        return latency_near_baseline(baseline, restored)

    recovered = wait_for(_near_baseline, timeout=15)
    base_median = baseline.get("median_rtt_ms") or 0
    delayed_median = delayed.get("median_rtt_ms") or 0
    detected = delayed_median >= max(300.0, base_median + 250.0)
    passed = (
        baseline.get("healthy") is True
        and added.returncode == 0
        and delayed.get("healthy") is True
        and detected
        and removed.returncode == 0
        and recovered
        and latency_near_baseline(baseline, restored)
        and recovery_verified(restored)
    )
    return scenario_row(
        "network_latency",
        passed=passed,
        detection=delayed,
        recovery={
            "claimed": bool(recovered and recovery_verified(restored) and latency_near_baseline(baseline, restored)),
            "observation": restored,
            "based_on_remediator_exit_code": False,
            "remediator_exit_code": removed.returncode,
            "near_baseline": latency_near_baseline(baseline, restored),
        },
        extra={"baseline": baseline, "threshold_ms": max(300.0, base_median + 250.0)},
    )


def _set_loss_ratio(ratio: float) -> subprocess.CompletedProcess[str]:
    script = (
        "import json,urllib.request;"
        f"req=urllib.request.Request('http://loss-proxy:18083/',"
        f"data=json.dumps({{'ratio':{ratio}}}).encode(),method='POST',"
        "headers={'Content-Type':'application/json'});"
        "print(urllib.request.urlopen(req, timeout=3).read().decode())"
    )
    return compose("exec", "-T", "probe", "python", "-B", "-c", script)


def _try_netem_loss(enable: bool) -> dict[str, Any]:
    compose("up", "-d", "--force-recreate", "--no-deps", "netem")
    if enable:
        applied = compose(
            "exec", "-T", "netem", "tc", "qdisc", "replace", "dev", "eth0", "root", "netem", "loss", "50%"
        )
    else:
        applied = compose("exec", "-T", "netem", "tc", "qdisc", "del", "dev", "eth0", "root")
    return {
        "attempted": True,
        "available": applied.returncode == 0,
        "stderr": (applied.stderr or "")[-200:],
    }


def run_packet_loss() -> dict[str, Any]:
    netem = _try_netem_loss(False)
    _set_loss_ratio(0.0)
    baseline = observe("packet", "--url", "http://loss-proxy:18082/observe", "--samples", "8")
    enabled = _set_loss_ratio(0.5)
    impaired = observe("packet", "--url", "http://loss-proxy:18082/observe", "--samples", "32")
    cleared = _set_loss_ratio(0.0)
    restored = None

    def _clear() -> bool:
        nonlocal restored
        restored = observe("packet", "--url", "http://loss-proxy:18082/observe", "--samples", "8")
        return restored.get("healthy") is True

    recovered = wait_for(_clear, timeout=15)
    detected = packet_loss_in_intended_band(impaired)
    passed = (
        baseline.get("healthy") is True
        and enabled.returncode == 0
        and detected
        and cleared.returncode == 0
        and recovered
        and recovery_verified(restored)
    )
    return scenario_row(
        "packet_loss",
        passed=passed,
        detection=impaired,
        recovery={
            "claimed": bool(recovered and recovery_verified(restored)),
            "observation": restored,
            "based_on_remediator_exit_code": False,
            "remediator_exit_code": cleared.returncode,
        },
        extra={
            "baseline": baseline,
            "method": "userspace_loss_proxy",
            "intended_loss_ratio": 0.5,
            "loss_band": [0.25, 0.75],
            "in_intended_band": detected,
            "netem": netem,
        },
    )


def run_dependency_outage() -> dict[str, Any]:
    before = http_healthy("http-dep")
    redis_before = observe("redis", "--host", "redis")
    stop = compose("stop", "redis")
    dep_down = wait_for(lambda: http_healthy("http-dep").get("healthy") is not True, timeout=15)
    detected_http = http_healthy("http-dep")
    detected_redis = observe("redis", "--host", "redis")
    start = compose("start", "redis")
    recovered_http = None
    recovered_redis = None

    def _dep_up() -> bool:
        nonlocal recovered_http, recovered_redis
        recovered_redis = observe("redis", "--host", "redis")
        recovered_http = http_healthy("http-dep")
        return recovered_redis.get("healthy") is True and recovered_http.get("healthy") is True

    recovered = wait_for(_dep_up, timeout=20)
    passed = (
        before.get("healthy") is True
        and redis_before.get("healthy") is True
        and stop.returncode == 0
        and dep_down
        and detected_http.get("healthy") is not True
        and detected_redis.get("healthy") is not True
        and start.returncode == 0
        and recovered
        and recovery_verified(recovered_http)
        and recovery_verified(recovered_redis)
    )
    return scenario_row(
        "dependency_outage",
        passed=passed,
        detection={"http": detected_http, "redis": detected_redis},
        recovery={
            "claimed": bool(recovered),
            "observation": recovered_http,
            "redis_observation": recovered_redis,
            "based_on_remediator_exit_code": False,
            "remediator_exit_code": start.returncode,
        },
    )


def run_monitoring_outage() -> dict[str, Any]:
    ready_before = observe("prometheus-ready", "--url", "http://prometheus:9090")
    app_before = http_healthy("http-a")
    stop = compose("stop", "prometheus")
    mon_down = wait_for(
        lambda: observe("prometheus-ready", "--url", "http://prometheus:9090").get("healthy") is not True,
        timeout=15,
    )
    detected = observe("prometheus-ready", "--url", "http://prometheus:9090")
    query_down = observe("prometheus", "--url", "http://prometheus:9090", "--expr", 'lab_up{service="http-a"}')
    app_during = http_healthy("http-a")
    start = compose("start", "prometheus")
    ready_after = None
    recovered_obs = None

    def _prom_scraped() -> bool:
        nonlocal ready_after, recovered_obs
        ready_after = observe("prometheus-ready", "--url", "http://prometheus:9090")
        recovered_obs = observe(
            "prometheus",
            "--url",
            "http://prometheus:9090",
            "--expr",
            'lab_up{service="http-a"}',
        )
        return ready_after.get("healthy") is True and monitoring_scrape_recovered(recovered_obs)

    recovered = wait_for(_prom_scraped, timeout=40)
    passed = (
        ready_before.get("healthy") is True
        and app_before.get("healthy") is True
        and stop.returncode == 0
        and mon_down
        and detected.get("healthy") is not True
        and query_down.get("healthy") is not True
        and app_during.get("healthy") is True
        and start.returncode == 0
        and recovered
        and monitoring_scrape_recovered(recovered_obs)
        and recovery_verified(recovered_obs)
    )
    return scenario_row(
        "monitoring_outage",
        passed=passed,
        detection={"prometheus": detected, "query": query_down, "app_still_up": app_during},
        recovery={
            "claimed": bool(
                recovered and recovery_verified(recovered_obs) and monitoring_scrape_recovered(recovered_obs)
            ),
            "observation": recovered_obs,
            "ready_observation": ready_after,
            "based_on_remediator_exit_code": False,
            "remediator_exit_code": start.returncode,
        },
    )


def run_failed_remediation() -> dict[str, Any]:
    compose("stop", "http-b")
    wait_for(lambda: http_healthy("http-b").get("healthy") is not True, timeout=15)
    detected = http_healthy("http-b")
    # Succeeds as a command, does not restore the service.
    remediator = _run(["true"], timeout=5)
    still_down = http_healthy("http-b")
    claimed = recovery_verified(still_down)
    passed = (
        detected.get("healthy") is not True
        and remediator.returncode == 0
        and still_down.get("healthy") is not True
        and claimed is False
    )
    compose("start", "http-b")
    wait_for(lambda: http_healthy("http-b").get("healthy") is True, timeout=20)
    return scenario_row(
        "failed_remediation",
        passed=passed,
        detection=detected,
        recovery={
            "claimed": False,
            "observation": still_down,
            "based_on_remediator_exit_code": False,
            "remediator_exit_code": remediator.returncode,
            "note": "remediator exited 0 while independent observation remained unhealthy",
        },
    )


def run_recovery_verification() -> dict[str, Any]:
    compose("stop", "http-b")
    wait_for(lambda: http_healthy("http-b").get("healthy") is not True, timeout=15)
    detected = http_healthy("http-b")
    false_remediator = _run(["true"], timeout=5)
    false_obs = http_healthy("http-b")
    false_claim = recovery_verified(false_obs)
    remediator_exit_is_not_recovery = false_remediator.returncode == 0 and false_claim is False
    start = compose("start", "http-b")
    recovered_obs = None

    def _up() -> bool:
        nonlocal recovered_obs
        recovered_obs = http_healthy("http-b")
        return recovered_obs.get("healthy") is True

    recovered = wait_for(_up, timeout=20)
    passed = (
        detected.get("healthy") is not True
        and remediator_exit_is_not_recovery
        and start.returncode == 0
        and recovered
        and recovery_verified(recovered_obs)
    )
    return scenario_row(
        "recovery_verification",
        passed=passed,
        detection=detected,
        recovery={
            "claimed": bool(recovered and recovery_verified(recovered_obs)),
            "observation": recovered_obs,
            "based_on_remediator_exit_code": False,
            "remediator_exit_code": start.returncode,
            "false_remediator_exit_code": false_remediator.returncode,
            "false_observation": false_obs,
            "command_success_alone_rejected": remediator_exit_is_not_recovery,
        },
    )


def run_repeated_incident_detection() -> dict[str, Any]:
    incidents = []
    for index in (1, 2):
        compose("stop", "http-b")
        down = wait_for(lambda: http_healthy("http-b").get("healthy") is not True, timeout=15)
        detected = http_healthy("http-b")
        incidents.append({"n": index, "detected": down and detected.get("healthy") is not True, "observation": detected})
        start = compose("start", "http-b")
        recovered_obs = None

        def _up() -> bool:
            nonlocal recovered_obs
            recovered_obs = http_healthy("http-b")
            return recovered_obs.get("healthy") is True

        recovered = wait_for(_up, timeout=20)
        incidents[-1]["recovered"] = bool(recovered and recovery_verified(recovered_obs))
        incidents[-1]["recovery_observation"] = recovered_obs
        incidents[-1]["remediator_exit_code"] = start.returncode
    passed = all(item["detected"] and item["recovered"] for item in incidents) and len(incidents) == 2
    last = incidents[-1]["recovery_observation"]
    return scenario_row(
        "repeated_incident_detection",
        passed=passed,
        detection={"incidents": [{"n": i["n"], "detected": i["detected"], "observation": i["observation"]} for i in incidents]},
        recovery={
            "claimed": bool(passed),
            "observation": last,
            "based_on_remediator_exit_code": False,
            "incident_count": len(incidents),
        },
        extra={"incidents": incidents},
    )


SCENARIO_FUNCS = {
    "service_unavailable": run_service_unavailable,
    "container_crash": run_container_crash,
    "dns_failure": run_dns_failure,
    "network_latency": run_network_latency,
    "packet_loss": run_packet_loss,
    "dependency_outage": run_dependency_outage,
    "monitoring_outage": run_monitoring_outage,
    "failed_remediation": run_failed_remediation,
    "recovery_verification": run_recovery_verification,
    "repeated_incident_detection": run_repeated_incident_detection,
}


def blocked_report(reason: str, result: str = NOT_EXECUTED) -> dict[str, Any]:
    report = {
        "acceptance_scope": ACCEPTANCE_SCOPE,
        "production_go": False,
        "production_pass": False,
        "result": result,
        "executed": False,
        "reason": reason,
        "scenarios": [
            {
                "id": scenario_id,
                "result": result,
                "executed": False,
                "reason": reason,
            }
            for scenario_id in SCENARIO_IDS
        ],
    }
    assert_honest_report(report)
    return report


def wait_stack() -> None:
    compose_ok("up", "-d", timeout=180)
    ready = wait_for(lambda: observe("grafana", "--url", "http://grafana:3000").get("healthy") is True, timeout=60)
    if not ready:
        raise LabError("grafana_not_ready")
    checks = [
        ("loki", lambda: observe("loki", "--url", "http://loki:3100").get("healthy") is True),
        ("prometheus", lambda: observe("prometheus-ready", "--url", "http://prometheus:9090").get("healthy") is True),
        ("http-a", lambda: http_healthy("http-a").get("healthy") is True),
        ("http-b", lambda: http_healthy("http-b").get("healthy") is True),
        ("http-dep", lambda: http_healthy("http-dep").get("healthy") is True),
        (
            "loss-proxy",
            lambda: observe("packet", "--url", "http://loss-proxy:18082/observe", "--samples", "3").get("healthy")
            is True,
        ),
        ("redis", lambda: observe("redis", "--host", "redis").get("healthy") is True),
        ("dns-udp", lambda: observe("dns", "--server", "dns", "--name", "app.lab.infraops.local").get("healthy") is True),
        (
            "prometheus-scrape",
            lambda: observe("prometheus", "--url", "http://prometheus:9090", "--expr", 'lab_up{service="http-a"}').get("healthy")
            is True,
        ),
    ]
    missing = [name for name, pred in checks if not wait_for(pred, timeout=40)]
    if missing:
        raise LabError("stack_not_ready:" + ",".join(missing))


def run_all(selected: list[str] | None = None) -> dict[str, Any]:
    available, reason = docker_available()
    if not available:
        return blocked_report(reason, NOT_EXECUTED)
    started_here = False
    try:
        wait_stack()
        started_here = True
        rows = []
        for scenario_id in selected or list(SCENARIO_IDS):
            restore_baseline()
            try:
                row = SCENARIO_FUNCS[scenario_id]()
            except Exception as exc:  # fail closed per scenario
                row = scenario_row(
                    scenario_id,
                    passed=False,
                    detection={"error": type(exc).__name__, "detail": str(exc)[:300]},
                )
            if row.get("result") not in {LAB_PASS, LAB_FAIL, NOT_EXECUTED, UNAVAILABLE}:
                row["result"] = LAB_FAIL
            rows.append(row)
        restore_baseline()
        passed = all(row.get("result") == LAB_PASS for row in rows)
        report = {
            "acceptance_scope": ACCEPTANCE_SCOPE,
            "production_go": False,
            "production_pass": False,
            "result": LAB_PASS if passed else LAB_FAIL,
            "executed": True,
            "scenarios": rows,
            "components": [
                "prometheus",
                "grafana",
                "loki",
                "redis",
                "http-a",
                "http-b",
                "http-dep",
                "dns",
                "toxiproxy",
                "loss-proxy",
                "netem",
            ],
        }
        assert_honest_report(report)
        return report
    except LabError as exc:
        return blocked_report(str(exc), UNAVAILABLE)
    finally:
        if started_here and os.environ.get("INFRAOPS_LAB_KEEP_UP") != "1":
            compose("down", "-v", timeout=60)


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated lab scenario runner")
    parser.add_argument("--evidence", default="")
    parser.add_argument("--scenario", action="append", dest="scenarios")
    parser.add_argument("--keep-up", action="store_true")
    args = parser.parse_args()
    if args.keep_up:
        os.environ["INFRAOPS_LAB_KEEP_UP"] = "1"
    selected = args.scenarios
    if selected:
        unknown = [item for item in selected if item not in SCENARIO_FUNCS]
        if unknown:
            print(json.dumps({"error": "unknown_scenario", "unknown": unknown}))
            return 2
    report = run_all(selected)
    text = json.dumps(report, indent=2, sort_keys=True)
    print(text)
    if args.evidence:
        Path(args.evidence).write_text(text + "\n", encoding="utf-8")
    if report.get("executed") is not True:
        return 2
    return 0 if report.get("result") == LAB_PASS else 1


if __name__ == "__main__":
    raise SystemExit(main())
