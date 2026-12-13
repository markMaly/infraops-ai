"""Capability-based health for explicitly enrolled Homebridge / custom APIs.

Does not invent addresses. Callers must supply enrolled identity, endpoint,
expected status/fields, timeouts and TLS policy. Mutation is never performed
here — recovery uses existing systemd/docker enrollment only.
"""
from __future__ import annotations

import json
import math
import re
import ssl
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

_SHA = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


def validate_enrollment(entry):
    if not isinstance(entry, dict):
        raise ValueError("invalid_enrollment")
    service_id = entry.get("service_id")
    if not isinstance(service_id, str) or not _SHA.fullmatch(service_id):
        raise ValueError("invalid_service_id")
    host = entry.get("host")
    if not isinstance(host, str) or not 1 <= len(host) <= 253:
        raise ValueError("invalid_host")
    health_url = entry.get("health_url")
    if not isinstance(health_url, str) or not health_url.startswith(("https://", "http://")):
        raise ValueError("invalid_health_url")
    method = entry.get("method") or "GET"
    if method not in ("GET", "HEAD"):
        raise ValueError("invalid_method")
    expected_status = entry.get("expected_status", 200)
    if type(expected_status) is not int or not 100 <= expected_status < 600:
        raise ValueError("invalid_expected_status")
    timeout = entry.get("timeout", 3)
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0.2 <= timeout <= 30:
        raise ValueError("invalid_timeout")
    verify_tls = entry.get("verify_tls", True) is True
    # SEC-12: HTTPS enrollments must verify certificates — never allow opt-out.
    if health_url.startswith("https://") and not verify_tls:
        raise ValueError("tls_verification_required")
    expected_fields = entry.get("expected_json_fields") or {}
    if not isinstance(expected_fields, dict) or len(expected_fields) > 16:
        raise ValueError("invalid_expected_fields")
    return {
        "service_id": service_id,
        "host": host,
        "health_url": health_url,
        "method": method,
        "expected_status": expected_status,
        "timeout": float(timeout),
        "verify_tls": verify_tls,
        "expected_json_fields": expected_fields,
        "service_type": entry.get("service_type") or "custom_api",
        "recovery": entry.get("recovery") or "none",
    }


def observe_enrolled_service(entry, *, now=None):
    """Read-only health observation against an enrolled contract."""
    spec = validate_enrollment(entry)
    stamp = time.time() if now is None else now
    if not (type(stamp) in (int, float) and math.isfinite(stamp) and stamp >= 0):
        return {"ok": False, "reason": "invalid_clock", "service_id": spec["service_id"]}
    # Prefer verified TLS for https; cleartext http uses no SSL context (SEC-12).
    ctx = ssl.create_default_context() if spec["health_url"].startswith("https://") else None
    req = Request(spec["health_url"], method=spec["method"])
    try:
        open_kwargs = {"timeout": spec["timeout"]}
        if ctx is not None:
            open_kwargs["context"] = ctx
        with urlopen(req, **open_kwargs) as resp:
            code = resp.status
            raw = resp.read(65536) if spec["method"] == "GET" else b""
    except HTTPError as exc:
        return {
            "ok": False,
            "reason": "http_error",
            "service_id": spec["service_id"],
            "status": exc.code,
            "observed": stamp,
            "source": "enrolled_service_health",
        }
    except (URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        return {
            "ok": False,
            "reason": type(exc).__name__,
            "service_id": spec["service_id"],
            "observed": stamp,
            "source": "enrolled_service_health",
        }
    if code != spec["expected_status"]:
        return {
            "ok": False,
            "reason": "status_mismatch",
            "service_id": spec["service_id"],
            "status": code,
            "observed": stamp,
            "source": "enrolled_service_health",
        }
    if spec["expected_json_fields"]:
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {
                "ok": False,
                "reason": "invalid_json",
                "service_id": spec["service_id"],
                "observed": stamp,
                "source": "enrolled_service_health",
            }
        if not isinstance(body, dict):
            return {
                "ok": False,
                "reason": "json_not_object",
                "service_id": spec["service_id"],
                "observed": stamp,
                "source": "enrolled_service_health",
            }
        for key, expected in spec["expected_json_fields"].items():
            if body.get(key) != expected:
                return {
                    "ok": False,
                    "reason": "field_mismatch",
                    "service_id": spec["service_id"],
                    "field": key,
                    "observed": stamp,
                    "source": "enrolled_service_health",
                }
    return {
        "ok": True,
        "service_id": spec["service_id"],
        "service_type": spec["service_type"],
        "host": spec["host"],
        "status": code,
        "observed": stamp,
        "source": "enrolled_service_health",
        "recovery": spec["recovery"],
    }
