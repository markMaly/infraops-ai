"""Production device capability catalog (XXXVI.5).

Unknown capabilities are explicitly unsupported or unverified — never healthy.
This catalog is observational; it does not enroll devices or authorize writes.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum


class CapabilityStatus(str, Enum):
    SUPPORTED_RO = "supported_read_only"
    SUPPORTED_ENROLLED = "supported_enrolled_mutation"
    UNSUPPORTED = "unsupported"
    UNVERIFIED = "unverified"
    NOT_DEPLOYED = "not_deployed"


@dataclass(frozen=True)
class DeviceCapability:
    device_id: str
    display_name: str
    category: str
    status: CapabilityStatus
    health_probe: str | None
    remediation_interface: str | None
    notes: str


DEVICE_CATALOG: tuple[DeviceCapability, ...] = (
    DeviceCapability("mikrotik_ccr2004", "MikroTik CCR2004", "routing", CapabilityStatus.UNVERIFIED, "routeros_api_ro", "mikrotik_access_enable", "Physical writes NO-GO until live acceptance"),
    DeviceCapability("mikrotik_crs310", "MikroTik CRS310", "switching", CapabilityStatus.UNVERIFIED, "routeros_api_ro", "mikrotik_port_recovery", "Physical writes NO-GO"),
    DeviceCapability("mikrotik_crs328", "MikroTik CRS328", "switching", CapabilityStatus.UNVERIFIED, "routeros_api_ro", "mikrotik_port_recovery", "Physical writes NO-GO"),
    DeviceCapability("starlink_wan", "Starlink primary WAN", "wan", CapabilityStatus.SUPPORTED_RO, "wan_health", None, "Read-only health; no automatic dish control"),
    DeviceCapability("teltonika_5g", "Teltonika 5G secondary WAN", "wan", CapabilityStatus.SUPPORTED_RO, "wan_health", None, "Failover observation only"),
    DeviceCapability("zyxel_nwa210ax", "Zyxel NWA210AX v2", "wifi", CapabilityStatus.UNVERIFIED, "zyxel_wifi_ro", None, "Controller path unverified in production"),
    DeviceCapability("technitium_dns1", "Technitium DNS primary (.36)", "dns", CapabilityStatus.SUPPORTED_ENROLLED, "dns_live_probe", "technitium_autonomous_recovery", "Start-only; both-DNS verify; atomic reservation"),
    DeviceCapability("technitium_dns2", "Technitium DNS secondary (.23)", "dns", CapabilityStatus.SUPPORTED_ENROLLED, "dns_live_probe", "technitium_autonomous_recovery", "Surviving peer evidence required"),
    DeviceCapability("qnap_nas", "QNAP NAS", "storage", CapabilityStatus.UNVERIFIED, "qnap_storage_health", "qnap_enrolled_maintenance", "Physical acceptance required"),
    DeviceCapability("ubuntu_nuc", "Ubuntu NUC servers", "compute", CapabilityStatus.SUPPORTED_RO, "ubuntu_host_adapter", "systemd_docker_start", "NUC deploy freeze holds"),
    DeviceCapability("raspberry_pi_api", "Raspberry Pi API services", "compute", CapabilityStatus.UNVERIFIED, "application_health", None, "Inventory incomplete"),
    DeviceCapability("homebridge", "Homebridge", "smarthome", CapabilityStatus.NOT_DEPLOYED, None, None, "Only where actually deployed"),
    DeviceCapability("fibaro_hc3", "Fibaro HC3", "smarthome", CapabilityStatus.SUPPORTED_RO, "fibaro_health", None, "Actuators forced disabled in RO metrics"),
    DeviceCapability("grafana", "Grafana", "observability", CapabilityStatus.SUPPORTED_RO, "endpoint_live_probe", None, "Monitoring only"),
    DeviceCapability("prometheus", "Prometheus", "observability", CapabilityStatus.SUPPORTED_RO, "endpoint_live_probe", None, "Scrapes only"),
    DeviceCapability("cloudflare_tunnel", "Cloudflare Tunnel", "edge", CapabilityStatus.SUPPORTED_RO, "cloudflare_auto", None, "No tunnel mutation in freeze"),
    DeviceCapability("docker", "Docker", "runtime", CapabilityStatus.SUPPORTED_ENROLLED, "docker_recovery", "full_auto_docker_start", "Host-helper fencing required"),
    DeviceCapability("systemd", "systemd", "runtime", CapabilityStatus.SUPPORTED_ENROLLED, "enrolled_service_health", "full_auto_service_start", "Host-helper fencing required"),
    DeviceCapability("plex", "Plex Media Server", "media", CapabilityStatus.UNVERIFIED, "application_health", "plex_enrolled_maintenance", "Via QNAP path when enrolled"),
    DeviceCapability("jira", "Jira", "itsm", CapabilityStatus.SUPPORTED_RO, "jira_sync", None, "Hermetic/WireMock in CI; live SaaS NO-GO for authority"),
)


def classify_capability(device_id: str) -> DeviceCapability:
    for row in DEVICE_CATALOG:
        if row.device_id == device_id:
            return row
    return DeviceCapability(
        device_id=device_id,
        display_name=device_id,
        category="unknown",
        status=CapabilityStatus.UNSUPPORTED,
        health_probe=None,
        remediation_interface=None,
        notes="Unknown device — explicitly unsupported",
    )


def catalog_snapshot() -> dict:
    rows = []
    for row in DEVICE_CATALOG:
        payload = asdict(row)
        payload["status"] = row.status.value
        # Never report unavailable / unsupported as healthy.
        payload["healthy"] = False if row.status in (
            CapabilityStatus.UNSUPPORTED,
            CapabilityStatus.UNVERIFIED,
            CapabilityStatus.NOT_DEPLOYED,
        ) else None
        rows.append(payload)
    return {
        "devices": rows,
        "counts": {
            status.value: sum(1 for r in DEVICE_CATALOG if r.status == status)
            for status in CapabilityStatus
        },
        "authority": "none",
        "automatic_write": False,
        "phase": 36,
    }
