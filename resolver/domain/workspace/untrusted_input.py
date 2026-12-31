"""Treat Jira and operator-supplied text as untrusted data, never commands."""
import re

_WORKSPACE_SECRET = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|bearer\s+[a-z0-9\-._~+/]+=*|sk-[a-z0-9]{8,}|ghp_[a-z0-9]{20,})"
)
_WORKSPACE_COMMANDISH = re.compile(
    r"(?i)(\brm\s+-rf\b|\bcurl\s+|\bwget\s+|\bchmod\s+|\bchown\s+|\bsudo\s+|"
    r"\bssh\s+|\beval\s*\(|\bexec\s*\(|os\.system|subprocess\.|/bin/sh|"
    r"ignore previous instructions|run this command|execute the following)"
)
_WORKSPACE_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def workspace_redact_text(value, limit=2000):
    if not isinstance(value, str):
        return ""
    text = _WORKSPACE_CONTROL.sub(" ", value)[: max(0, int(limit))]
    return _WORKSPACE_SECRET.sub("[redacted]", text)


def workspace_text_contains_command(value):
    if not isinstance(value, str) or not value:
        return False
    return bool(_WORKSPACE_COMMANDISH.search(value))


def workspace_sanitize_external_text(value, limit=2000):
    text = workspace_redact_text(value, limit=limit)
    return {
        "text": text,
        "untrusted": True,
        "contains_command_like_text": workspace_text_contains_command(value if isinstance(value, str) else ""),
        "executable": False,
        "authority": "none",
    }
