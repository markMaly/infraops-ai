"""SSH host identity enrollment and change detection."""


def ssh_host_identity_decision(*, expected_fingerprint, observed_fingerprint, enrolled):
    if not observed_fingerprint:
        return {"allowed": False, "state": "UNKNOWN", "reason": "host_key_unobserved"}
    if not enrolled or not expected_fingerprint:
        return {
            "allowed": False,
            "state": "CONFIGURATION_INVALID",
            "reason": "unknown_host_requires_explicit_trust",
            "observed_fingerprint": observed_fingerprint,
        }
    if expected_fingerprint != observed_fingerprint:
        return {
            "allowed": False,
            "state": "HOST_IDENTITY_CHANGED",
            "reason": "changed_host_key_blocked",
            "expected_fingerprint": expected_fingerprint,
            "observed_fingerprint": observed_fingerprint,
            "automatic_accept": False,
        }
    return {"allowed": True, "state": "HEALTHY", "reason": "host_key_matched", "automatic_accept": False}
