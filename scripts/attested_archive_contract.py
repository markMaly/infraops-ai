"""Read-only validation of the package-native Docker save archive.

This is not deployment authorization. The caller must independently verify
the attestation, use protected immutable staging, and consume approval
before any Docker mutation. Never extract archive members to disk.
"""
from __future__ import annotations

import hashlib
import json
import re
import tarfile
from pathlib import Path

from trusted_release_provenance import EXACT_FROZEN

ARCHIVE_TAG = "infraops-ai:2.38.1-remount"
_HEX64 = re.compile(r"[0-9a-f]{64}")
_MAX_METADATA = 16 * 1024 * 1024


def _metadata(archive: tarfile.TarFile, name: str) -> bytes:
    matches = [member for member in archive.getmembers() if member.name == name]
    if len(matches) != 1 or not matches[0].isfile() or matches[0].size > _MAX_METADATA:
        raise ValueError("archive_metadata_invalid")
    stream = archive.extractfile(matches[0])
    if stream is None:
        raise ValueError("archive_metadata_missing")
    with stream:
        return stream.read(_MAX_METADATA + 1)


def validate_archive(path: Path, *, expected_sha256: str,
                     expected_image_id: str) -> tuple[bool, str]:
    """Check archive bytes, single image config digest, tag and runtime command."""
    if not isinstance(expected_sha256, str) or not _HEX64.fullmatch(expected_sha256):
        return False, "archive_digest_invalid"
    if (not isinstance(expected_image_id, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_image_id)
            or expected_image_id == EXACT_FROZEN):
        return False, "archive_image_identity_invalid"
    path = Path(path)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        return False, "archive_path_invalid"
    try:
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected_sha256:
                return False, "archive_digest_mismatch"
            stream.seek(0)
            with tarfile.open(fileobj=stream, mode="r:gz") as archive:
                manifest = json.loads(_metadata(archive, "manifest.json"))
                if not isinstance(manifest, list) or len(manifest) != 1:
                    return False, "archive_single_image_required"
                entry = manifest[0]
                tags = entry.get("RepoTags") if isinstance(entry, dict) else None
                if not isinstance(tags, list) or ARCHIVE_TAG not in tags:
                    return False, "archive_tag_invalid"
                config_name = entry.get("Config")
                if not isinstance(config_name, str) or not re.fullmatch(
                    r"(?:blobs/sha256/[0-9a-f]{64}|[0-9a-f]{64}\.json)", config_name
                ):
                    return False, "archive_config_name_invalid"
                raw = _metadata(archive, config_name)
                if "sha256:" + hashlib.sha256(raw).hexdigest() != expected_image_id:
                    return False, "archive_image_identity_mismatch"
                config = json.loads(raw)
                runtime = config.get("config") if isinstance(config, dict) else None
                if not isinstance(runtime, dict):
                    return False, "archive_runtime_invalid"
                if runtime.get("Cmd") != ["-m", "resolver.bootstrap.agent_main"]:
                    return False, "archive_runtime_command_mismatch"
                if runtime.get("User") != "10001:10001":
                    return False, "archive_runtime_user_mismatch"
            stream.seek(0)
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected_sha256:
                return False, "archive_changed_during_validation"
    except (OSError, ValueError, TypeError, tarfile.TarError, EOFError):
        return False, "archive_invalid"
    return True, "archive_contract_verified"
