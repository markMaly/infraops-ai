"""SSH authentication-only probe. Requires Paramiko and independently enrolled host keys."""
import io
import time
from urllib.parse import urlsplit

def ssh_probe(enrolled_endpoint, known_hosts_file):
    import paramiko
    parsed = urlsplit(enrolled_endpoint)
    if parsed.scheme != "ssh" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ValueError("Invalid SSH endpoint")
    host, port = parsed.hostname, parsed.port if parsed.port is not None else 22
    if port == 0:
        raise ValueError('Invalid SSH port')
    def probe(profile):
        if profile["endpoint"].rstrip("/") != enrolled_endpoint.rstrip("/"):
            return False
        key = None
        for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
            try:
                key = cls.from_private_key(io.StringIO(profile["private_key"]))
                break
            except (paramiko.SSHException, ValueError):
                continue
        if key is None:
            return False
        deadline = time.monotonic() + 15
        client = paramiko.SSHClient()
        try:
            client.load_host_keys(known_hosts_file)
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.connect(host, port=port, username=profile["username"], pkey=key,
                           timeout=5, banner_timeout=5, auth_timeout=5,
                           allow_agent=False, look_for_keys=False)
            transport = client.get_transport()
            return bool(time.monotonic() < deadline and transport and transport.is_authenticated())
        finally:
            client.close()
    return probe
