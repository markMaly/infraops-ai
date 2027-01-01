"""Pluggable secret providers. Missing keys fail closed and never fall back to plaintext."""
import json
import os
from pathlib import Path


class SecretProviderError(RuntimeError):
    pass


def credential_master_key(environ=None):
    env = os.environ if environ is None else environ
    path = (env.get("INFRAOPS_CREDENTIAL_KEY_FILE") or "").strip()
    if path:
        key_path = Path(path)
        if not key_path.is_file():
            raise SecretProviderError("master_key_unavailable")
        value = key_path.read_text(encoding="utf-8").strip()
        if not value:
            raise SecretProviderError("master_key_unavailable")
        return value.encode("ascii")
    value = (env.get("INFRAOPS_CREDENTIAL_KEY") or "").strip()
    if not value:
        raise SecretProviderError("master_key_unavailable")
    return value.encode("ascii")


def _fernet(environ=None):
    from cryptography.fernet import Fernet
    return Fernet(credential_master_key(environ))


class EnvironmentSecretProvider:
    name = "environment"

    def available(self):
        return True

    def put(self, ref, secret):
        raise SecretProviderError("environment_secrets_are_externally_provisioned")

    def get(self, ref):
        value = os.environ.get(ref)
        if not value:
            raise SecretProviderError("credential_unavailable")
        return value.encode("utf-8")


class MountedFileSecretProvider:
    name = "docker_file"

    def available(self):
        roots = [Path("/run/secrets"), Path(os.environ.get("INFRAOPS_SECRET_DIR") or "/run/secrets")]
        return any(root.is_dir() for root in roots)

    def _path(self, ref):
        if not isinstance(ref, str) or "/" in ref or ref.startswith("."):
            raise SecretProviderError("invalid_secret_ref")
        for root in (Path(os.environ.get("INFRAOPS_SECRET_DIR") or "/run/secrets"), Path("/run/secrets")):
            candidate = root / ref
            if candidate.is_file():
                return candidate
        raise SecretProviderError("credential_unavailable")

    def put(self, ref, secret):
        raise SecretProviderError("mounted_secrets_are_externally_provisioned")

    def get(self, ref):
        return self._path(ref).read_bytes().strip()


class EncryptedLocalSecretProvider:
    name = "encrypted_local"

    def __init__(self, store):
        self.store = store

    def available(self):
        try:
            credential_master_key()
            return True
        except SecretProviderError:
            return False

    def put(self, ref, secret):
        if not self.available():
            raise SecretProviderError("master_key_unavailable")
        token = _fernet().encrypt(secret if isinstance(secret, bytes) else str(secret).encode("utf-8"))
        self.store.put_ciphertext(ref, token)
        return True

    def get(self, ref):
        if not self.available():
            raise SecretProviderError("master_key_unavailable")
        token = self.store.get_ciphertext(ref)
        if token is None:
            raise SecretProviderError("credential_unavailable")
        return _fernet().decrypt(token)

    def rotate_master_key(self, new_key):
        from cryptography.fernet import Fernet
        old = _fernet()
        replacement = Fernet(new_key if isinstance(new_key, bytes) else str(new_key).encode("ascii"))
        for ref, token in self.store.list_ciphertexts():
            self.store.put_ciphertext(ref, replacement.encrypt(old.decrypt(token)))
        return {"rotated": True, "plaintext_written": False}


class VaultSecretProvider:
    name = "vault"

    def available(self):
        return bool(os.environ.get("INFRAOPS_VAULT_ADDR") and os.environ.get("INFRAOPS_VAULT_TOKEN"))

    def _request(self, method, path, body=None):
        import urllib.error
        import urllib.request
        if not self.available():
            raise SecretProviderError("vault_unavailable")
        addr = os.environ["INFRAOPS_VAULT_ADDR"].rstrip("/")
        if not addr.startswith("https://") and os.environ.get("INFRAOPS_VAULT_ALLOW_HTTP") != "1":
            raise SecretProviderError("vault_tls_required")
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            addr + path,
            data=data,
            method=method,
            headers={"X-Vault-Token": os.environ["INFRAOPS_VAULT_TOKEN"], "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                raw = response.read(65537)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise SecretProviderError("vault_unavailable") from exc
        if len(raw) > 65536:
            raise SecretProviderError("vault_response_too_large")
        return json.loads(raw.decode() or "{}")

    def put(self, ref, secret):
        payload = secret.decode("utf-8") if isinstance(secret, bytes) else str(secret)
        self._request("POST", "/v1/secret/data/" + ref, {"data": {"value": payload}})
        return True

    def get(self, ref):
        data = self._request("GET", "/v1/secret/data/" + ref)
        value = (((data.get("data") or {}).get("data") or {}).get("value"))
        if not value:
            raise SecretProviderError("credential_unavailable")
        return str(value).encode("utf-8")


def secret_provider_for(name, store):
    if name == "environment":
        return EnvironmentSecretProvider()
    if name == "docker_file":
        return MountedFileSecretProvider()
    if name == "encrypted_local":
        return EncryptedLocalSecretProvider(store)
    if name == "vault":
        return VaultSecretProvider()
    if name == "nordpass":
        from resolver.infrastructure.secrets.nordpass_provider import NordPassSecretProvider
        return NordPassSecretProvider(store)
    raise SecretProviderError("unknown_secret_provider")
