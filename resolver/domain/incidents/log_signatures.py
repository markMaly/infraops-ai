"""Deterministic log aggregation. Raw lines are redacted before any AI use."""
import re

from resolver.domain.workspace.untrusted_input import workspace_redact_text, workspace_text_contains_command

_SPACE = re.compile(r"\s+")
_NUMBER = re.compile(r"\b\d+\b")


def log_signature(line):
    text = workspace_redact_text(str(line or ""), 500).lower()
    text = _NUMBER.sub("#", text)
    return _SPACE.sub(" ", text).strip()[:180]


def log_analyze(lines, *, healthy_lines=None):
    rows = [str(line) for line in (lines or []) if str(line).strip()]
    healthy = [str(line) for line in (healthy_lines or []) if str(line).strip()]
    groups = {}
    command_like = 0
    for line in rows:
        if workspace_text_contains_command(line):
            command_like += 1
        key = log_signature(line)
        bucket = groups.setdefault(key, {"signature": key, "count": 0, "sample": workspace_redact_text(line, 240)})
        bucket["count"] += 1
    healthy_keys = {log_signature(line) for line in healthy}
    patterns = sorted(groups.values(), key=lambda row: (-row["count"], row["signature"]))
    new_patterns = [row for row in patterns if row["signature"] not in healthy_keys]
    return {
        "patterns": patterns[:20],
        "new_patterns": new_patterns[:10],
        "line_count": len(rows),
        "unique_signatures": len(groups),
        "command_like_lines": command_like,
        "raw_logs_forwarded": False,
        "redacted": True,
        "authority": "none",
    }
