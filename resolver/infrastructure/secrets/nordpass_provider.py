"""Official NordPass CLI adapter. Master Password is never stored or accepted here."""
import json
import os
import shutil
import subprocess
from pathlib import Path

from resolver.domain.credentials.profiles import nordpass_item_id_valid


NORDPASS_ALLOWED_COMMANDS = frozenset({
    ("--version",),
    ("whoami", "--format", "json"),
    ("folder", "list", "--format", "json"),
})
NORDPASS_SECRET_FIELDS = frozenset({"password", "note", "private_key", "credential", "custom"})


class NordPassProviderError(RuntimeError):
    pass


def nordpass_runtime_mode(environ=None):
    env = os.environ if environ is None else environ
    mode = str(env.get("INFRAOPS_NORDPASS_MODE") or "NORDPASS_PROVISIONED").upper()
    if mode not in ("NORDPASS_DIRECT", "NORDPASS_PROVISIONED", "EXISTING_EXTERNAL_SECRET"):
        return "NORDPASS_PROVISIONED"
    return mode


def nordpass_cli_path(environ=None):
    env = os.environ if environ is None else environ
    configured = (env.get("INFRAOPS_NORDPASS_CLI") or "").strip()
    if configured:
        path = Path(configured)
        if path.name != "np" and env.get("INFRAOPS_NORDPASS_ALLOW_TEST_CLI") != "1":
            raise NordPassProviderError("nordpass_cli_rejected")
        if not path.is_file() or not os.access(path, os.X_OK):
            raise NordPassProviderError("nordpass_cli_unavailable")
        return str(path)
    found = shutil.which("np")
    if not found:
        raise NordPassProviderError("nordpass_cli_unavailable")
    return found


def _classify_cli_failure(stderr, stdout):
    text = ((stderr or "") + "\n" + (stdout or "")).lower()
    if "not signed" in text or "sign in" in text or "signin" in text or "session" in text and "expir" in text:
        return "SESSION_EXPIRED"
    if "unlock" in text or "locked" in text or "master password" in text:
        return "VAULT_LOCKED"
    if "not found" in text or "no item" in text:
        return "CREDENTIAL_MISSING"
    return "NORDPASS_UNAVAILABLE"


def nordpass_run(args, *, timeout=8, environ=None):
    if not isinstance(args, (list, tuple)) or not args:
        raise NordPassProviderError("nordpass_command_rejected")
    command = tuple(str(part) for part in args)
    allowed = command in NORDPASS_ALLOWED_COMMANDS
    item_get = (
        len(command) >= 6
        and command[0] == "item"
        and command[1] == "get"
        and nordpass_item_id_valid(command[2])
        and command[3] == "--field"
        and command[5:] == ("--format", "json")
        and (command[4] in NORDPASS_SECRET_FIELDS or command[4].startswith("custom:"))
    )
    item_meta = (
        len(command) == 5
        and command[0] == "item"
        and command[1] == "get"
        and nordpass_item_id_valid(command[2])
        and command[3:] == ("--format", "json")
    )
    folder_items = (
        len(command) == 6
        and command[0] == "item"
        and command[1] == "list"
        and command[2] == "--folder"
        and command[4:] == ("--format", "json")
        and command[3]
        and "/" not in command[3]
    )
    if not (allowed or item_get or item_meta or folder_items):
        raise NordPassProviderError("nordpass_command_rejected")
    if any(part.startswith("-") and part not in {"--version", "--format", "--field", "--folder"} and not part.startswith("custom:") for part in command[1:]):
        # Flags are already constrained by the allow shapes above.
        pass
    executable = nordpass_cli_path(environ)
    try:
        completed = subprocess.run(
            [executable, *command],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={key: value for key, value in os.environ.items() if key != "NORDPASS_MASTER_PASSWORD"},
        )
    except FileNotFoundError as exc:
        raise NordPassProviderError("nordpass_cli_unavailable") from exc
    except subprocess.TimeoutExpired as exc:
        raise NordPassProviderError("nordpass_unavailable") from exc
    if completed.returncode != 0:
        raise NordPassProviderError(_classify_cli_failure(completed.stderr, completed.stdout))
    return completed.stdout


def nordpass_provider_status(environ=None):
    mode = nordpass_runtime_mode(environ)
    status = {
        "provider": "nordpass",
        "runtime_mode": mode,
        "unattended_direct_supported": False,
        "cli_available": False,
        "authenticated": False,
        "vault_locked": None,
        "session_expired": False,
        "account": None,
        "master_password_stored": False,
        "secrets_returned": False,
    }
    try:
        nordpass_run(["--version"], environ=environ)
        status["cli_available"] = True
    except NordPassProviderError as exc:
        status["reason"] = str(exc)
        return status
    try:
        raw = nordpass_run(["whoami", "--format", "json"], environ=environ)
        payload = json.loads(raw or "{}")
        status["authenticated"] = True
        status["account"] = payload.get("email") or payload.get("account")
        status["vault_locked"] = False
    except NordPassProviderError as exc:
        reason = str(exc)
        status["reason"] = reason
        status["session_expired"] = reason == "SESSION_EXPIRED"
        status["vault_locked"] = reason == "VAULT_LOCKED"
        status["authenticated"] = reason == "VAULT_LOCKED"
        return status
    except json.JSONDecodeError:
        status["reason"] = "NORDPASS_UNAVAILABLE"
    return status


def nordpass_read_field(item_id, field="password", *, account=None, environ=None):
    if not nordpass_item_id_valid(item_id):
        raise NordPassProviderError("invalid_nordpass_item_id")
    env = os.environ if environ is None else environ
    expected = (account or env.get("INFRAOPS_NORDPASS_ACCOUNT") or "").strip()
    status = nordpass_provider_status(env)
    if not status["cli_available"]:
        raise NordPassProviderError(status.get("reason") or "nordpass_cli_unavailable")
    if status.get("session_expired") or not status["authenticated"]:
        raise NordPassProviderError(status.get("reason") or "SESSION_EXPIRED")
    if status.get("vault_locked"):
        raise NordPassProviderError("VAULT_LOCKED")
    if expected and status.get("account") and status["account"] != expected:
        raise NordPassProviderError("wrong_nordpass_account")
    raw = nordpass_run(["item", "get", item_id, "--field", field, "--format", "json"], environ=env)
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise NordPassProviderError("nordpass_unavailable") from exc
    value = payload.get("value") if isinstance(payload, dict) else None
    if value is None and isinstance(payload, dict):
        value = payload.get(field) or payload.get("password")
    if not value:
        raise NordPassProviderError("CREDENTIAL_MISSING")
    return str(value).encode("utf-8")


def nordpass_item_metadata(item_id, *, environ=None):
    if not nordpass_item_id_valid(item_id):
        raise NordPassProviderError("invalid_nordpass_item_id")
    raw = nordpass_run(["item", "get", item_id, "--format", "json"], environ=environ)
    payload = json.loads(raw or "{}")
    if not isinstance(payload, dict):
        raise NordPassProviderError("CREDENTIAL_MISSING")
    return {
        "id": payload.get("id") or item_id,
        "title": payload.get("title") or payload.get("name"),
        "type": payload.get("type"),
        "folder": payload.get("folder"),
        "updated": payload.get("updated") or payload.get("modified"),
        "secrets_returned": False,
    }


def nordpass_folder_metadata(folder, *, environ=None):
    if not isinstance(folder, str) or not folder or "/" in folder:
        raise NordPassProviderError("invalid_nordpass_folder")
    raw = nordpass_run(["item", "list", "--folder", folder, "--format", "json"], environ=environ)
    rows = json.loads(raw or "[]")
    result = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        result.append({
            "id": row.get("id"),
            "title": row.get("title") or row.get("name"),
            "type": row.get("type"),
            "folder": folder,
            "secrets_returned": False,
        })
    return result


class NordPassSecretProvider:
    name = "nordpass"

    def __init__(self, store=None):
        self.store = store

    def available(self):
        status = nordpass_provider_status()
        mode = status["runtime_mode"]
        if mode == "NORDPASS_DIRECT":
            return bool(status["cli_available"] and status["authenticated"] and status["vault_locked"] is False)
        return True

    def put(self, ref, secret):
        raise NordPassProviderError("nordpass_secrets_are_externally_managed")

    def get(self, ref):
        mode = nordpass_runtime_mode()
        if mode == "EXISTING_EXTERNAL_SECRET":
            raise NordPassProviderError("existing_external_secret_required")
        if mode == "NORDPASS_PROVISIONED":
            if not isinstance(ref, str) or "/" in ref or ref.startswith("."):
                raise NordPassProviderError("invalid_secret_ref")
            for root in (Path(os.environ.get("INFRAOPS_SECRET_DIR") or "/run/secrets"), Path("/run/secrets")):
                candidate = root / ref
                if candidate.is_file():
                    return candidate.read_bytes().strip()
            raise NordPassProviderError("provisioned_credential_unavailable")
        return nordpass_read_field(ref)
