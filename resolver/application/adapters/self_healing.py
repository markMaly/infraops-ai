"""Concrete Phase 6 self-heal adapters (not ports).

Fail-closed / unavailable implementations. Test fakes stay in ``tests/helpers``.
Caller-supplied probe maps never establish independent recovery evidence.
"""
from __future__ import annotations

import json
import shutil
import socket
import subprocess
import urllib.error
import urllib.request
import uuid
from typing import Mapping, Sequence
from urllib.parse import urljoin, urlparse

from resolver.application.ports.self_healing import (
    HealAdapterRegistryPort,
    HealDeviceAdapterPort,
    HealIndependentProbePort,
    HealLiveProbeCollectorPort,
)
from resolver.domain.contracts.self_healing import (
    AdapterDryRunResult,
    CascadePrecheckEvidence,
    HealSignal,
    HealVerifyResult,
    TwinScenarioStatus,
)


class UnavailableTwinScenarioPort:
    """Honest unavailable twin — never fabricates cascade simulation evidence."""

    def run_cascade_scenario(
        self,
        *,
        scenario: str,
        target: str,
        plan_id: str | None = None,
    ) -> TwinScenarioStatus:
        return TwinScenarioStatus(
            status="DEPENDENCY_BLOCKED",
            reason=f"twin_unavailable:{scenario}:{target}:{plan_id or '-'}",
            physical_writes=False,
            admission_auto_granted=False,
        )


class UnavailableHealOutcomeMemoryPort:
    """Honest unavailable memory — never claims persisted verified outcomes."""

    def record_verified_outcome(
        self,
        *,
        plan_id: str,
        verified: bool,
        reason: str,
        fingerprint: str | None = None,
    ) -> Mapping[str, object]:
        return {
            "status": "unavailable",
            "reason": "memory_port_unavailable",
            "plan_id": plan_id,
            "verified": verified,
            "outcome_reason": reason,
            "fingerprint": fingerprint,
            "physical_writes": False,
            "persisted": False,
            "fabricated": False,
        }


class UnavailableHealIndependentProbePort:
    """No second-source observer — verification cannot claim independent evidence."""

    def observe(
        self,
        *,
        plan_id: str,
        subject: str,
        expected_probes: Sequence[str],
    ) -> Mapping[str, object]:
        return {
            "attested": False,
            "source": "unavailable",
            "observed": {},
            "plan_id": plan_id,
            "subject": subject,
            "expected_probes": list(expected_probes),
            "reason": "independent_observer_unavailable",
            "fabricated": False,
        }


_ADAPTER_DRY_RUN_ACTIONS: dict[str, tuple[str, ...]] = {
    "technitium": ("simulate_dns_recover", "verify_dns_probes"),
    "mikrotik": ("simulate_forward_recover", "verify_link_probes"),
    "ubuntu_host": ("simulate_unit_recover", "verify_systemd_probes"),
    "watchdog": ("simulate_watchdog_restart", "verify_control_plane"),
    "continuous": ("simulate_adapter_tick", "verify_adapter_health"),
}


class BlockedHealDeviceAdapter:
    """Hermetic device adapter: dry-run OK, execute always DEPENDENCY_BLOCKED."""

    def __init__(self, adapter_id: str):
        if not str(adapter_id or "").strip():
            raise ValueError("adapter_id_required")
        self.adapter_id = str(adapter_id).strip()

    def dry_run(self, *, signal: HealSignal, plan_id: str | None = None) -> AdapterDryRunResult:
        actions = _ADAPTER_DRY_RUN_ACTIONS.get(
            self.adapter_id, ("escalate_unsupported_adapter",)
        )
        if self.adapter_id not in _ADAPTER_DRY_RUN_ACTIONS:
            return AdapterDryRunResult(
                adapter_id=self.adapter_id,
                mode="dry_run",
                status="DEPENDENCY_BLOCKED",
                reason=f"unsupported_adapter:{self.adapter_id}",
                action_kinds=("escalate_unsupported_adapter",),
            )
        return AdapterDryRunResult(
            adapter_id=self.adapter_id,
            mode="dry_run",
            status="IMPLEMENTED",
            reason=f"dry_run_only:{self.adapter_id}:{plan_id or signal.id}",
            action_kinds=actions,
        )

    def execute(self, *, signal: HealSignal, plan_id: str | None = None) -> AdapterDryRunResult:
        return AdapterDryRunResult(
            adapter_id=self.adapter_id,
            mode="execute",
            status="DEPENDENCY_BLOCKED",
            reason=(
                f"physical_execute_blocked:{self.adapter_id}:"
                f"{plan_id or signal.id}:operator_go_required"
            ),
            action_kinds=(),
        )


class StaticHealAdapterRegistry:
    """Fail-closed adapter registry with empty production maps."""

    def __init__(self, supported: set[str] | None = None):
        self._supported = set(
            supported
            or {
                "technitium",
                "mikrotik",
                "ubuntu_host",
                "watchdog",
                "continuous",
            }
        )

    def is_supported(self, adapter_id: str | None) -> bool:
        if not adapter_id:
            return False
        return adapter_id in self._supported

    def production_maps_empty(self) -> bool:
        return True


class HealDeviceAdapterRouter:
    """Route by adapter_id; fail-closed; production maps always empty."""

    def __init__(
        self,
        *,
        adapters: Mapping[str, HealDeviceAdapterPort] | None = None,
        registry: HealAdapterRegistryPort | None = None,
    ):
        default = {aid: BlockedHealDeviceAdapter(aid) for aid in _ADAPTER_DRY_RUN_ACTIONS}
        self._adapters = dict(adapters or default)
        self._registry = registry or StaticHealAdapterRegistry(set(self._adapters))

    def production_maps_empty(self) -> bool:
        return self._registry.production_maps_empty()

    def dry_run(self, *, signal: HealSignal, plan_id: str | None = None) -> AdapterDryRunResult:
        if not self._registry.production_maps_empty():
            return AdapterDryRunResult(
                adapter_id=str(signal.adapter_id or "unknown"),
                mode="dry_run",
                status="DEPENDENCY_BLOCKED",
                reason="production_adapter_maps_must_remain_empty",
                action_kinds=("escalate",),
            )
        aid = signal.adapter_id
        if not aid or not self._registry.is_supported(aid) or aid not in self._adapters:
            return AdapterDryRunResult(
                adapter_id=str(aid or "unknown"),
                mode="dry_run",
                status="DEPENDENCY_BLOCKED",
                reason=f"unsupported_adapter:{aid or 'missing'}",
                action_kinds=("escalate_unsupported_adapter",),
            )
        return self._adapters[aid].dry_run(signal=signal, plan_id=plan_id)

    def execute(self, *, signal: HealSignal, plan_id: str | None = None) -> AdapterDryRunResult:
        aid = str(signal.adapter_id or "unknown")
        adapter = self._adapters.get(aid)
        if adapter is None:
            return AdapterDryRunResult(
                adapter_id=aid,
                mode="execute",
                status="DEPENDENCY_BLOCKED",
                reason=f"unsupported_adapter_execute:{aid}",
            )
        return adapter.execute(signal=signal, plan_id=plan_id)


_CALLER_SOURCES = frozenset({"", "caller", "orchestrator", "observed_probes"})
_HEALTHY_PROBE_VALUES = frozenset({"ok", "healthy", "recovered"})
_COLLECTOR_SOURCE = "verifier_owned_live_collector"
_SELF_ASSERTED_FLAGS = ("attested", "live_second_source", "independently_anchored")


def _observer_payload(raw: Mapping[str, object] | None) -> tuple[str, Mapping[str, object]]:
    """Inspect observer payload. Self-asserted flags never authorize verification."""
    if not isinstance(raw, Mapping):
        return "invalid_observation", {}
    observed = raw.get("observed") if isinstance(raw.get("observed"), Mapping) else {}
    if raw.get("fabricated") is True:
        return "observer_fabricated", observed
    source = str(raw.get("source") or "").strip().lower()
    if source in _CALLER_SOURCES:
        return "caller_source_not_independent", observed
    if any(raw.get(flag) is True for flag in _SELF_ASSERTED_FLAGS):
        return "self_asserted_live_flags", observed
    return "ok", observed


def _bound_text(collector: object, name: str) -> str | None:
    value = getattr(collector, name, None)
    if callable(value):
        try:
            value = value()
        except Exception:
            return None
    text = str(value or "").strip()
    return text or None


def _normalize_probe_binding(raw: Mapping[str, object] | None) -> dict[str, str] | None:
    """Accept only subject-locked probe_url bindings. Free-floating URLs are rejected."""
    if not isinstance(raw, Mapping):
        return None
    subject = str(raw.get("subject") or "").strip()
    probe_url = str(raw.get("probe_url") or "").strip()
    container_name = str(raw.get("container_name") or "").strip()
    if not subject or not probe_url:
        return None
    if raw.get("fabricated") is True:
        return None
    return {
        "subject": subject,
        "probe_url": probe_url,
        "container_name": container_name,
    }


def _http_health(url: str, *, timeout: float = 2.0) -> tuple[int | None, dict[str, object] | None, str]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            status = int(getattr(resp, "status", 0) or 0)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        status = int(exc.code)
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        return None, None, f"unreachable:{type(exc).__name__}"
    try:
        parsed = json.loads(raw) if raw else {}
        payload = parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        payload = None
    return status, payload, "ok"


def _docker_inspect_running(container_name: str) -> bool | None:
    """Return True/False from Docker inspect. None means inspect was not obtained."""
    binary = shutil.which("docker")
    if not binary or not container_name:
        return None
    try:
        proc = subprocess.run(
            [binary, "inspect", "--format", "{{.State.Running}}", container_name],
            check=False,
            capture_output=True,
            text=True,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return False
    text = (proc.stdout or "").strip().lower()
    if text == "true":
        return True
    if text == "false":
        return False
    return None


def _probe_url_port(probe_url: str) -> tuple[str | None, int | None]:
    parsed = urlparse(probe_url)
    host = (parsed.hostname or "").strip().lower() or None
    if parsed.port:
        return host, int(parsed.port)
    if parsed.scheme == "https":
        return host, 443
    if parsed.scheme == "http":
        return host, 80
    return host, None


def _docker_inspect_target_identity(container_name: str) -> dict[str, object] | None:
    """Inspect container subject label and published host port. None = inspect missing."""
    binary = shutil.which("docker")
    if not binary or not container_name:
        return None
    try:
        proc = subprocess.run(
            [
                binary,
                "inspect",
                "--format",
                '{{index .Config.Labels "infraops.heal.subject"}}|'
                '{{(index (index .NetworkSettings.Ports "8080/tcp") 0).HostPort}}',
                container_name,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return {"obtained": False, "subject": "", "host_port": None}
    text = (proc.stdout or "").strip()
    label, _, port_text = text.partition("|")
    host_port = None
    try:
        host_port = int(port_text.strip())
    except ValueError:
        host_port = None
    return {
        "obtained": True,
        "subject": str(label or "").strip(),
        "host_port": host_port,
    }


def _bind_probe_target_to_subject(
    *,
    probe_url: str,
    container_name: str | None,
    expected_subject: str,
    health_payload: Mapping[str, object] | None,
) -> tuple[bool, str, dict[str, object]]:
    """Confirm the live URL/container belongs to the recovery subject."""
    evidence: dict[str, object] = {
        "expected_subject": expected_subject,
        "health_subject": None,
        "container_subject": None,
        "probe_url_port": None,
        "container_host_port": None,
        "target_identity_bound": False,
    }
    health_subject = ""
    if isinstance(health_payload, Mapping):
        health_subject = str(health_payload.get("subject") or "").strip()
    evidence["health_subject"] = health_subject or None
    if not expected_subject:
        return False, "probe_target_unbound", evidence
    if health_subject != expected_subject:
        return False, "probe_target_unbound", evidence
    host, port = _probe_url_port(probe_url)
    evidence["probe_url_port"] = port
    if container_name:
        identity = _docker_inspect_target_identity(container_name)
        if identity is None or identity.get("obtained") is not True:
            return False, "probe_target_unbound", evidence
        container_subject = str(identity.get("subject") or "").strip()
        host_port = identity.get("host_port")
        evidence["container_subject"] = container_subject or None
        evidence["container_host_port"] = host_port
        if container_subject != expected_subject:
            return False, "probe_target_unbound", evidence
        if host not in {"127.0.0.1", "localhost", "::1"}:
            return False, "probe_target_unbound", evidence
        if not isinstance(host_port, int) or port != host_port:
            return False, "probe_target_unbound", evidence
    evidence["target_identity_bound"] = True
    return True, "probe_target_bound", evidence


def _verifier_live_probe(
    *,
    probe_url: str,
    container_name: str | None,
    expected: Sequence[str],
    plan_id: str,
    subject: str,
) -> tuple[bool, str, dict[str, object]]:
    """Verifier-owned live probe. Collector payloads are never evidence."""
    health_url = urljoin(probe_url.rstrip("/") + "/", "health")
    health_status, health_payload, health_reason = _http_health(health_url)
    reachable = health_status is not None and health_reason == "ok"
    health_value = "unreachable"
    if reachable and isinstance(health_payload, Mapping):
        raw = str(health_payload.get("status") or "").strip().lower()
        if health_status == 200 and raw in _HEALTHY_PROBE_VALUES:
            health_value = "ok"
        elif raw:
            health_value = raw
        else:
            health_value = "failed"
    elif reachable:
        health_value = "failed"
    identity_ok, identity_reason, identity_evidence = _bind_probe_target_to_subject(
        probe_url=probe_url,
        container_name=container_name,
        expected_subject=str(subject or "").strip(),
        health_payload=health_payload if isinstance(health_payload, Mapping) else None,
    )
    inspect_running = _docker_inspect_running(container_name) if container_name else None
    if inspect_running is True:
        container_value = "ok"
    elif inspect_running is False:
        container_value = "failed"
    else:
        container_value = "not_inspected"
    observed = {
        "http_health": health_value,
        "container_running": container_value,
        "process_active": (
            "ok" if container_value == "ok" and health_value == "ok" else "failed"
        ),
    }
    collection = {
        "source": _COLLECTOR_SOURCE,
        "reachable": reachable,
        "observed": observed,
        "http_status": health_status,
        "plan_id": plan_id,
        "subject": subject,
        "expected_probes": list(expected),
        "probe_url": probe_url,
        "container_name": container_name,
        "inspect_obtained": inspect_running is not None,
        "reason": "live_probe_observed" if reachable else "live_probe_target_unreachable",
        "fabricated": False,
        "command_ok_ignored": True,
        "collector_payload_ignored": True,
        "target_identity": identity_evidence,
        "target_identity_bound": bool(identity_ok),
    }
    if not reachable:
        return False, "live_probe_target_unreachable", collection
    if not identity_ok:
        collection["reason"] = identity_reason
        return False, identity_reason, collection
    if health_value not in _HEALTHY_PROBE_VALUES:
        return False, "recovery_probe_failed", collection
    if "container_running" in expected:
        if inspect_running is None:
            return False, "container_inspect_not_obtained", collection
        if inspect_running is not True:
            return False, "recovery_probe_failed", collection
    missing = [
        probe
        for probe in expected
        if str(observed.get(probe) or "").strip().lower() not in _HEALTHY_PROBE_VALUES
    ]
    if missing:
        return False, "recovery_probe_failed", collection
    return True, "independent_recovery_probe_ok", collection


class AttestedHealVerificationPort:
    """Verify only against a verifier-owned live probe of the bound subject.

    Injected collector payloads, collector probe_url redirects, caller maps,
    remediator HTTP 200, injected observers, and self-asserted flags never
    verify a run. Probe binding must be subject-locked to the recovery subject.
    """

    def __init__(
        self,
        collector: HealLiveProbeCollectorPort | None = None,
        *,
        probe_url: str | None = None,
        container_name: str | None = None,
        bound_subject: str | None = None,
        probe_binding: Mapping[str, object] | None = None,
    ):
        self._collector = collector
        # Collector probe_url / container_name / probe_binding are never trusted:
        # a decoy collector can redirect the live probe off the recovery subject.
        # Binding must be subject-locked via constructor or verify(probe_binding=).
        self._binding = _normalize_probe_binding(
            probe_binding
            or (
                {
                    "subject": bound_subject,
                    "probe_url": probe_url,
                    "container_name": container_name,
                }
                if bound_subject and probe_url
                else None
            )
        )
        self.last_collection: Mapping[str, object] | None = None

    def verify(
        self,
        *,
        plan_id: str,
        expected_probes: Sequence[str],
        observed_probes: Mapping[str, object] | None = None,
        http_status_ok: bool | None = None,
        emergency_stop: bool = False,
        independent_observer: HealIndependentProbePort | None = None,
        subject: str = "",
        probe_binding: Mapping[str, object] | None = None,
    ) -> HealVerifyResult:
        # Caller-supplied maps are claims only — never independent evidence.
        _ = observed_probes
        self.last_collection = None
        if emergency_stop:
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason="emergency_stop",
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        expected = [p for p in expected_probes if isinstance(p, str) and p]
        if not expected:
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason="expected_probes_required",
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        observer = independent_observer or UnavailableHealIndependentProbePort()
        raw = observer.observe(
            plan_id=plan_id,
            subject=subject or plan_id,
            expected_probes=expected,
        )
        status, observed = _observer_payload(raw if isinstance(raw, Mapping) else None)
        _ = observed
        if status == "observer_fabricated":
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason="observer_fabricated",
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        if status == "caller_source_not_independent":
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason="caller_source_not_independent",
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        if status == "self_asserted_live_flags":
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason="self_asserted_live_flags",
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        # Remediator subject binding wins. Collector attribute redirects are ignored.
        binding = _normalize_probe_binding(probe_binding) or self._binding
        if binding is None:
            if self._collector is None and independent_observer is None:
                reason = (
                    "http_200_is_not_verification"
                    if http_status_ok is True
                    else (
                        "caller_probes_are_not_independent_evidence"
                        if observed_probes
                        else "independent_observer_required"
                    )
                )
            else:
                reason = "live_probe_binding_required"
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason=reason,
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        recovery_subject = str(subject or "").strip()
        if recovery_subject and binding["subject"] != recovery_subject:
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}",
                plan_id=plan_id,
                verified=False,
                reason="probe_subject_mismatch",
                http_status_ok=http_status_ok,
                independent_evidence=False,
            )
        # Collector.collect() payloads and probe_url attributes are claims only.
        if self._collector is not None:
            _ = self._collector.collect(
                plan_id=plan_id,
                subject=recovery_subject or binding["subject"],
                expected_probes=expected,
            )
            # Ignore any collector.probe_url / container_name claim at verify time.
            _ = _bound_text(self._collector, "probe_url")
            _ = _bound_text(self._collector, "container_name")
        ok, reason, collection = _verifier_live_probe(
            probe_url=binding["probe_url"],
            container_name=binding["container_name"] or None,
            expected=expected,
            plan_id=plan_id,
            subject=recovery_subject or binding["subject"],
        )
        collection = dict(collection)
        collection["bound_subject"] = binding["subject"]
        collection["collector_binding_ignored"] = True
        self.last_collection = collection
        return HealVerifyResult(
            id=f"hver_{uuid.uuid4().hex}",
            plan_id=plan_id,
            verified=ok,
            reason=reason,
            http_status_ok=http_status_ok,
            independent_evidence=ok,
        )


class CascadeProtectionHealAdapter:
    """Wraps JI-15 cascade_protection_precheck for heal planners."""

    def precheck(
        self,
        *,
        target: str,
        signal: HealSignal,
        emergency_stop: bool = False,
        unified_stop_active: bool = False,
    ) -> CascadePrecheckEvidence:
        from resolver.application.use_cases.cascade_protection import cascade_protection_precheck

        raw = cascade_protection_precheck(
            target=target,
            emergency_stop=emergency_stop,
            unified_stop_active=unified_stop_active,
            plan_id=signal.id,
        )
        blocks = tuple(
            str(b.get("code") or b.get("reason") or b)
            for b in (raw.get("blocks") or [])
            if b is not None
        )
        completed = bool(raw.get("ok") is not False and raw.get("completed", True))
        allowed = bool(raw.get("allow") or raw.get("allowed")) and not blocks
        if emergency_stop or unified_stop_active:
            return CascadePrecheckEvidence(
                completed=True,
                allowed=False,
                reason="emergency_stop",
                target=target,
                blocks=("emergency_stop",),
            )
        reason = str(raw.get("reason") or ("cascade_ok" if allowed else "cascade_blocked"))
        return CascadePrecheckEvidence(
            completed=completed,
            allowed=allowed and completed,
            reason=reason,
            target=target,
            blocks=blocks,
        )
