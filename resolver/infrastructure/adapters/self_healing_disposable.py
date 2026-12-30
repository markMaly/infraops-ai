"""Disposable Docker recovery target and verifier-owned live probe collector.

Local sandbox only. Never writes production infrastructure. Verification
uses collector-obtained HTTP observations, not remediator command results
and not self-asserted observer flags.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Mapping, Sequence
from urllib.parse import urljoin


COLLECTOR_SOURCE = "verifier_owned_live_collector"
_HEALTHY = frozenset({"ok", "healthy", "recovered"})
_SERVER_PATH = Path(__file__).resolve().parent / "disposable_heal_target_server.py"
_DEFAULT_IMAGE = os.environ.get("PHASE6_DISPOSABLE_IMAGE", "python:3.12-alpine")


def docker_available() -> bool:
    binary = shutil.which("docker")
    if not binary:
        return False
    try:
        proc = subprocess.run(
            [binary, "info"],
            check=False,
            capture_output=True,
            text=True,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def _docker(*args: str, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    binary = shutil.which("docker")
    if not binary:
        raise RuntimeError("docker_unavailable")
    return subprocess.run(
        [binary, *args],
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _http_json(url: str, *, method: str = "GET", timeout: float = 2.0) -> tuple[int | None, dict[str, object] | None, str]:
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            status = int(getattr(resp, "status", 0) or 0)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        status = int(exc.code)
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        return None, None, f"unreachable:{type(exc).__name__}"
    payload: dict[str, object] | None
    try:
        parsed = json.loads(raw) if raw else {}
        payload = parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        payload = None
    return status, payload, "ok"


class DisposableHealTarget:
    """Starts and stops one local disposable recovery container."""

    def __init__(
        self,
        *,
        image: str = _DEFAULT_IMAGE,
        subject: str | None = None,
        name: str | None = None,
    ):
        self.image = image
        self.subject = subject or f"disposable-heal-{uuid.uuid4().hex[:10]}"
        self.name = name or f"infraops-heal-{uuid.uuid4().hex[:12]}"
        self.container_id: str | None = None
        self.base_url: str | None = None
        self.host_port: int | None = None

    def start(self, *, initial: str = "failed") -> Mapping[str, object]:
        if not docker_available():
            return {
                "started": False,
                "reason": "docker_unavailable",
                "physical_writes": False,
                "fabricated": False,
            }
        if not _SERVER_PATH.is_file():
            return {
                "started": False,
                "reason": "target_server_missing",
                "physical_writes": False,
                "fabricated": False,
            }
        pull = _docker("image", "inspect", self.image, timeout=15)
        if pull.returncode != 0:
            pulled = _docker("pull", self.image, timeout=120)
            if pulled.returncode != 0:
                return {
                    "started": False,
                    "reason": "image_unavailable",
                    "detail": (pulled.stderr or pulled.stdout)[-400:],
                    "physical_writes": False,
                    "fabricated": False,
                }
        _docker("rm", "-f", self.name, timeout=20)
        run = _docker(
            "run",
            "-d",
            "--name",
            self.name,
            "--publish",
            "127.0.0.1::8080",
            "--label",
            f"infraops.heal.subject={self.subject}",
            "--volume",
            f"{_SERVER_PATH}:/target/server.py:ro",
            self.image,
            "python",
            "/target/server.py",
            "--host",
            "0.0.0.0",
            "--port",
            "8080",
            "--initial",
            initial,
            "--subject",
            self.subject,
            timeout=40,
        )
        if run.returncode != 0:
            return {
                "started": False,
                "reason": "container_start_failed",
                "detail": (run.stderr or run.stdout)[-400:],
                "physical_writes": False,
                "fabricated": False,
            }
        self.container_id = (run.stdout or "").strip() or self.name
        port = self._published_port()
        if port is None:
            self.stop()
            return {
                "started": False,
                "reason": "published_port_unavailable",
                "physical_writes": False,
                "fabricated": False,
            }
        self.host_port = port
        self.base_url = f"http://127.0.0.1:{port}"
        if not self._wait_reachable():
            self.stop()
            return {
                "started": False,
                "reason": "target_not_reachable",
                "physical_writes": False,
                "fabricated": False,
            }
        return {
            "started": True,
            "reason": "disposable_target_started",
            "subject": self.subject,
            "container": self.name,
            "base_url": self.base_url,
            "physical_writes": False,
            "fabricated": False,
        }

    def _published_port(self) -> int | None:
        inspect = _docker(
            "inspect",
            "--format",
            "{{(index (index .NetworkSettings.Ports \"8080/tcp\") 0).HostPort}}",
            self.name,
            timeout=10,
        )
        if inspect.returncode != 0:
            return None
        text = (inspect.stdout or "").strip()
        try:
            port = int(text)
        except ValueError:
            return None
        return port if port > 0 else None

    def _wait_reachable(self, *, attempts: int = 25) -> bool:
        if not self.base_url:
            return False
        url = urljoin(self.base_url + "/", "health")
        for _ in range(attempts):
            status, _payload, reason = _http_json(url)
            if status is not None and reason == "ok":
                return True
            time.sleep(0.2)
        return False

    def running(self) -> bool:
        inspect = _docker("inspect", "--format", "{{.State.Running}}", self.name, timeout=8)
        return inspect.returncode == 0 and (inspect.stdout or "").strip().lower() == "true"

    def stop(self) -> Mapping[str, object]:
        _docker("rm", "-f", self.name, timeout=20)
        self.container_id = None
        self.base_url = None
        self.host_port = None
        return {"stopped": True, "physical_writes": False, "fabricated": False}


class DisposableHealRemediator:
    """Issues the recover command. Command HTTP 200 is not recovery evidence."""

    def __init__(self, target: DisposableHealTarget):
        self._target = target

    def probe_binding(self) -> Mapping[str, object]:
        """Subject-locked binding for the remediator target — not a collector claim."""
        return {
            "subject": self._target.subject,
            "probe_url": self._target.base_url,
            "container_name": self._target.name,
            "physical_writes": False,
            "fabricated": False,
        }

    def remediate(self, *, plan_id: str, subject: str) -> Mapping[str, object]:
        base = self._target.base_url
        if subject and subject != self._target.subject:
            return {
                "command_ok": False,
                "reason": "remediator_subject_mismatch",
                "plan_id": plan_id,
                "subject": subject,
                "physical_writes": False,
                "fabricated": False,
                "command_is_not_recovery": True,
            }
        if not base:
            return {
                "command_ok": False,
                "reason": "disposable_target_unreachable",
                "plan_id": plan_id,
                "subject": subject,
                "physical_writes": False,
                "fabricated": False,
            }
        status, payload, reason = _http_json(urljoin(base + "/", "recover"), method="POST")
        command_ok = status == 200 and isinstance(payload, Mapping) and payload.get("command") == "ok"
        return {
            "command_ok": command_ok,
            "http_status": status,
            "reason": "recover_command_issued" if command_ok else f"recover_command_failed:{reason}",
            "plan_id": plan_id,
            "subject": subject,
            "physical_writes": False,
            "fabricated": False,
            "command_is_not_recovery": True,
        }

    def restore_pre_state(self, *, plan_id: str, subject: str) -> Mapping[str, object]:
        base = self._target.base_url
        if not base:
            return {
                "restored": False,
                "reason": "disposable_target_unreachable",
                "plan_id": plan_id,
                "subject": subject,
                "physical_writes": False,
            }
        status, payload, reason = _http_json(urljoin(base + "/", "fail"), method="POST")
        restored = status == 200 and isinstance(payload, Mapping) and payload.get("status") == "failed"
        return {
            "restored": restored,
            "http_status": status,
            "reason": "pre_state_restored" if restored else f"restore_failed:{reason}",
            "plan_id": plan_id,
            "subject": subject,
            "physical_writes": False,
        }


class LiveHealProbeCollector:
    """Verifier-owned collector. Observes the disposable target; never mints flags."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        target: DisposableHealTarget | None = None,
    ):
        self._base_url = base_url
        self._target = target

    @property
    def probe_url(self) -> str | None:
        return self._url()

    @property
    def container_name(self) -> str | None:
        if self._target is None:
            return None
        name = str(self._target.name or "").strip()
        return name or None

    @property
    def bound_subject(self) -> str | None:
        if self._target is None:
            return None
        subject = str(self._target.subject or "").strip()
        return subject or None

    def probe_binding(self) -> Mapping[str, object] | None:
        """Subject-locked binding only when backed by a disposable target."""
        if self._target is None or not self.bound_subject or not self.probe_url:
            return None
        return {
            "subject": self.bound_subject,
            "probe_url": self.probe_url,
            "container_name": self.container_name,
            "physical_writes": False,
            "fabricated": False,
        }

    def _url(self) -> str | None:
        if self._target is not None and self._target.base_url:
            return self._target.base_url
        return self._base_url

    def collect(
        self,
        *,
        plan_id: str,
        subject: str,
        expected_probes: Sequence[str],
    ) -> Mapping[str, object]:
        base = self._url()
        observed: dict[str, object] = {}
        if not base:
            return {
                "source": COLLECTOR_SOURCE,
                "reachable": False,
                "observed": observed,
                "plan_id": plan_id,
                "subject": subject,
                "expected_probes": list(expected_probes),
                "reason": "live_probe_target_unreachable",
                "fabricated": False,
                "command_ok_ignored": True,
            }
        health_status, health_payload, health_reason = _http_json(urljoin(base + "/", "health"))
        reachable = health_status is not None and health_reason == "ok"
        health_value = "unreachable"
        if reachable and isinstance(health_payload, Mapping):
            raw = str(health_payload.get("status") or "").strip().lower()
            if health_status == 200 and raw in _HEALTHY:
                health_value = "ok"
            elif raw:
                health_value = raw
            else:
                health_value = "failed"
        elif reachable:
            health_value = "failed"
        inspect_obtained = False
        if self._target is not None:
            inspect_obtained = True
            container_value = "ok" if self._target.running() else "failed"
        else:
            # HTTP reachability is not Docker inspect.
            container_value = "not_inspected"
        observed["http_health"] = health_value
        observed["container_running"] = container_value
        observed["process_active"] = (
            "ok" if container_value == "ok" and health_value == "ok" else "failed"
        )
        return {
            "source": COLLECTOR_SOURCE,
            "reachable": reachable,
            "observed": observed,
            "http_status": health_status,
            "plan_id": plan_id,
            "subject": subject,
            "expected_probes": list(expected_probes),
            "reason": "live_probe_observed" if reachable else "live_probe_target_unreachable",
            "fabricated": False,
            "command_ok_ignored": True,
            "inspect_obtained": inspect_obtained,
            "base_url": base,
        }
