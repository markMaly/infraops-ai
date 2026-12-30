"""Provider inference response and failure contracts."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


class ModelArtifactVerifierPort(ABC):
    @abstractmethod
    def verify_artifact_digest(self, endpoint: str, model: str) -> str:
        raise NotImplementedError


@dataclass(frozen=True)
class ProviderResponse:
	"""Normalized provider result; transport code supplies the raw response."""

	text: str
	input_tokens: int | None = None
	output_tokens: int | None = None
	model: str = ""
	request_id: str = ""


def normalize_provider_usage(usage: Any, input_key: str, output_key: str) -> tuple[int | None, int | None]:
	if usage is None:
		return None, None
	if not isinstance(usage, dict):
		raise ValueError("provider_usage_invalid")
	input_tokens, output_tokens = usage.get(input_key), usage.get(output_key)
	if (type(input_tokens) is not int or input_tokens < 0
			or type(output_tokens) is not int or output_tokens < 0):
		raise ValueError("provider_usage_invalid")
	return input_tokens, output_tokens


def classify_provider_error(status: int | None, *, retry_after: str | None = None) -> dict[str, Any]:
	"""Classify transport failures for bounded retry/fallback decisions."""
	if status == 429:
		return {"kind": "rate_limited", "retryable": True, "retry_after": retry_after}
	if status is not None and status >= 500:
		return {"kind": "provider_unavailable", "retryable": True, "retry_after": retry_after}
	if status in (401, 403):
		return {"kind": "provider_not_authorized", "retryable": False, "retry_after": None}
	if status is not None and 400 <= status < 500:
		return {"kind": "provider_request_rejected", "retryable": False, "retry_after": None}
	return {"kind": "provider_transport_error", "retryable": True, "retry_after": retry_after}
