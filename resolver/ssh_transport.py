"""Typed SSH transport for AUD-R3-01 operator B+C (Paramiko; no OpenSSH client).

Production uses Paramiko only: RejectPolicy, enrolled known_hosts, no agent,
no look_for_keys, exec_command only (never interactive shell). OpenSSH
``/usr/bin/ssh`` is forbidden — never a silent fallback.

AUD-R4-03: ``INFRAOPS_SSH_BIN`` selects a hermetic (non-OpenSSH) absolute stub
only under an **explicit isolated test/hermetic gate** at this transport
boundary: ``INFRAOPS_SSH_ISOLATED_TEST=1`` plus test/lab deployment markers.
Production and release modes reject hermetic executable overrides. Controls
are layered: path/realpath blacklist **and** test-mode posture — neither
alone is sufficient. Invalid/forbidden overrides raise; they never fall
through to Paramiko or OpenSSH.
"""
from __future__ import annotations

import io
import os
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional, Protocol, Sequence

# Absolute paths that must never be used (vulnerable / system OpenSSH client).
_FORBIDDEN_SSH_BINS = frozenset(
    {
        "/usr/bin/ssh",
        "/bin/ssh",
        "/usr/local/bin/ssh",
        "/usr/sbin/ssh",
        "/sbin/ssh",
    }
)
_SYSTEM_SSH_PARENTS = frozenset(
    {
        "/usr/bin",
        "/bin",
        "/usr/local/bin",
        "/usr/sbin",
        "/sbin",
    }
)

# Isolated hermetic CI / lab markers (must be exclusive — no prod/release mix).
# E2E already sets INFRAOPS_DEPLOYMENT=test with INFRAOPS_SSH_BIN fake stubs.
_ISOLATED_TEST_DEPLOYMENTS = frozenset({"test", "testing", "lab"})
_PRODUCTION_RELEASE_DEPLOYMENTS = frozenset({"production", "prod", "release"})
_ISOLATED_TEST_FLAG = "INFRAOPS_SSH_ISOLATED_TEST"


@dataclass(frozen=True)
class SSHTarget:
    """Resolved SSH endpoint — credentials stay on disk paths, never in argv logs."""

    host: str
    port: int
    username: str
    identity_file: Path
    known_hosts_file: Path
    host_key_algorithms: Optional[tuple[str, ...]] = None
    # When set, Paramiko loads this OpenSSH config only to resolve alias→fields
    # (already resolved targets leave this None).
    config_path: Optional[Path] = None
    alias: Optional[str] = None


@dataclass(frozen=True)
class SSHResult:
    exit_code: Optional[int]
    stdout: bytes
    stderr: bytes
    timed_out: bool

    @property
    def stdout_text(self) -> str:
        return self.stdout.decode("utf-8", "replace")

    @property
    def stderr_text(self) -> str:
        return self.stderr.decode("utf-8", "replace")


class SSHTransport(Protocol):
    def run(
        self,
        target: SSHTarget,
        command: str,
        *,
        timeout: float,
        cancel_event: Optional[threading.Event] = None,
        output_limit: Optional[int] = None,
    ) -> SSHResult: ...


def _deployment_markers() -> set[str]:
    return {
        (os.environ.get(k) or "").strip().lower()
        for k in ("INFRAOPS_DEPLOYMENT", "INFRAOPS_ENV")
    } - {""}


def production_or_release_ssh_mode() -> bool:
    """True when deployment labels mark production/prod/release (AUD-R4-03)."""
    return bool(_deployment_markers() & _PRODUCTION_RELEASE_DEPLOYMENTS)


def _explicit_isolated_test_flag() -> bool:
    flag = (os.environ.get(_ISOLATED_TEST_FLAG) or "").strip().lower()
    return flag in ("1", "true", "yes", "on")


def ssh_isolated_test_mode() -> bool:
    """AUD-R4-03 explicit isolated test/hermetic posture for INFRAOPS_SSH_BIN.

    Layered (neither deploy config nor path blacklist alone):

    1. ``INFRAOPS_SSH_ISOLATED_TEST=1`` — explicit transport-boundary flag
    2. ``INFRAOPS_DEPLOYMENT`` / ``INFRAOPS_ENV`` ⊆ {test, testing, lab}
    3. No production/prod/release markers (those always reject)

    E2E sets ``INFRAOPS_DEPLOYMENT=test`` plus the isolated flag with fake-ssh.
    """
    if production_or_release_ssh_mode():
        return False
    if not _explicit_isolated_test_flag():
        return False
    markers = _deployment_markers()
    if not markers or not markers <= _ISOLATED_TEST_DEPLOYMENTS:
        return False
    return True


def _forbid_openssh_bin(path: str) -> None:
    """Reject system OpenSSH client paths, including symlink realpaths (B+C)."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("OpenSSH client fallback forbidden (AUD-R3-01 B+C)")
    try:
        resolved = str(Path(path).resolve())
    except OSError as exc:
        raise ValueError("OpenSSH client fallback forbidden (AUD-R3-01 B+C)") from exc
    if path in _FORBIDDEN_SSH_BINS or resolved in _FORBIDDEN_SSH_BINS:
        raise ValueError("OpenSSH client fallback forbidden (AUD-R3-01 B+C)")
    resolved_path = Path(resolved)
    if resolved_path.name == "ssh":
        parent = str(resolved_path.parent)
        if parent in _SYSTEM_SSH_PARENTS or "openssh" in resolved.lower():
            raise ValueError("OpenSSH client fallback forbidden (AUD-R3-01 B+C)")
    name = Path(path).name
    if name == "ssh" and "openssh" in path.lower():
        raise ValueError("OpenSSH client fallback forbidden (AUD-R3-01 B+C)")


def hermetic_ssh_bin() -> Optional[str]:
    """Return absolute hermetic stub path, or None for Paramiko production path.

    Unset → Paramiko. Set but invalid/forbidden/non-isolated → raise (no
    silent Paramiko or OpenSSH fallback). AUD-R4-03.
    """
    raw = os.environ.get("INFRAOPS_SSH_BIN")
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str) or not raw.startswith("/") or len(raw) > 4096:
        raise ValueError("Invalid INFRAOPS_SSH_BIN")
    _forbid_openssh_bin(raw)
    if production_or_release_ssh_mode():
        raise ValueError(
            "INFRAOPS_SSH_BIN forbidden in production/release (AUD-R4-03)"
        )
    if not ssh_isolated_test_mode():
        raise ValueError(
            "INFRAOPS_SSH_BIN requires isolated test-mode "
            f"({_ISOLATED_TEST_FLAG}=1 and "
            "INFRAOPS_DEPLOYMENT=test|testing|lab) (AUD-R4-03)"
        )
    return raw


def parse_ssh_config_alias(config_path: Path, alias: str) -> SSHTarget:
    """Resolve Host alias via OpenSSH config file (Paramiko SSHConfig)."""
    import paramiko

    if not isinstance(alias, str) or not alias or len(alias) > 64:
        raise ValueError("Invalid enrolled SSH alias")
    text = config_path.read_text(encoding="utf-8")
    cfg = paramiko.SSHConfig()
    cfg.parse(io.StringIO(text))
    entry = cfg.lookup(alias)
    host = entry.get("hostname") or alias
    user = entry.get("user")
    if not user:
        raise ValueError("SSH config missing User for alias")
    port = int(entry.get("port") or 22)
    identities = entry.get("identityfile") or []
    if isinstance(identities, str):
        identities = [identities]
    if not identities:
        raise ValueError("SSH config missing IdentityFile for alias")
    identity = Path(os.path.expanduser(identities[0]))
    known = entry.get("userknownhostsfile")
    if isinstance(known, list):
        known = known[0] if known else None
    if not known:
        # Match historical OpenSSH -F conf behavior: Relative known_hosts beside conf.
        known = str(config_path.parent / "known_hosts")
    known_path = Path(os.path.expanduser(str(known).split()[0]))
    algos = entry.get("hostkeyalgorithms")
    host_key_algorithms = None
    if isinstance(algos, str) and algos.strip():
        host_key_algorithms = tuple(a.strip() for a in algos.split(",") if a.strip())
    elif isinstance(algos, list) and algos:
        host_key_algorithms = tuple(algos)
    return SSHTarget(
        host=host,
        port=port,
        username=user,
        identity_file=identity,
        known_hosts_file=known_path,
        host_key_algorithms=host_key_algorithms,
        config_path=config_path,
        alias=alias,
    )


def direct_target(
    *,
    host: str,
    username: str,
    identity_file: Path,
    known_hosts_file: Path,
    port: int = 22,
    host_key_algorithms: Optional[Sequence[str]] = None,
) -> SSHTarget:
    if not host or not username:
        raise ValueError("Invalid SSH target")
    return SSHTarget(
        host=host,
        port=port,
        username=username,
        identity_file=Path(identity_file),
        known_hosts_file=Path(known_hosts_file),
        host_key_algorithms=tuple(host_key_algorithms) if host_key_algorithms else None,
    )


def _load_private_key(identity_file: Path):
    import paramiko

    data = identity_file.read_text(encoding="utf-8")
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return cls.from_private_key(io.StringIO(data))
        except (paramiko.SSHException, ValueError):
            continue
    raise ValueError("Unsupported or unreadable SSH identity")


class ParamikoSSHTransport:
    """Production SSH transport — strict host keys, credential isolation, cancel."""

    def run(
        self,
        target: SSHTarget,
        command: str,
        *,
        timeout: float,
        cancel_event: Optional[threading.Event] = None,
        output_limit: Optional[int] = None,
    ) -> SSHResult:
        import paramiko

        if not isinstance(command, str) or not command:
            raise ValueError("SSH command required")
        if timeout <= 0 or timeout > 600:
            raise ValueError("Invalid SSH timeout")
        if not target.known_hosts_file.is_file():
            raise ValueError("Known hosts file required")
        if not target.identity_file.is_file():
            raise ValueError("Identity file required")
        key = _load_private_key(target.identity_file)
        client = paramiko.SSHClient()
        stdout_buf = bytearray()
        stderr_buf = bytearray()
        timed_out = False
        exit_code: Optional[int] = None
        try:
            client.load_host_keys(str(target.known_hosts_file))
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            deadline = time.monotonic() + timeout
            client.connect(
                hostname=target.host,
                port=target.port,
                username=target.username,
                pkey=key,
                timeout=min(5.0, timeout),
                banner_timeout=min(5.0, timeout),
                auth_timeout=min(5.0, timeout),
                allow_agent=False,
                look_for_keys=False,
            )
            transport = client.get_transport()
            if transport is None or not transport.is_authenticated():
                raise ValueError("SSH connection or host authentication failed")
            # known_hosts + RejectPolicy enforce enrolled keys (incl. ed25519-only NUC).
            if target.host_key_algorithms:
                opts = transport.get_security_options()
                preferred = [a for a in target.host_key_algorithms if a]
                if preferred and hasattr(opts, "key_types"):
                    opts.key_types = list(preferred)
            stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
            stdin.close()
            limit = output_limit if output_limit is not None else 8 * 1024 * 1024

            def _drain(chan, buf: bytearray):
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    if time.monotonic() >= deadline:
                        break
                    chunk = chan.read(65536)
                    if not chunk:
                        break
                    room = max(0, limit - len(buf))
                    if room:
                        buf.extend(chunk[:room])

            readers = [
                threading.Thread(target=_drain, args=(stdout, stdout_buf), daemon=True),
                threading.Thread(target=_drain, args=(stderr, stderr_buf), daemon=True),
            ]
            for t in readers:
                t.start()
            while any(t.is_alive() for t in readers):
                if cancel_event is not None and cancel_event.is_set():
                    timed_out = True
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                time.sleep(0.01)
            for t in readers:
                t.join(timeout=0.5)
            if timed_out or (cancel_event is not None and cancel_event.is_set()):
                try:
                    transport.close()
                except Exception:
                    pass
                return SSHResult(
                    exit_code=None,
                    stdout=bytes(stdout_buf),
                    stderr=bytes(stderr_buf),
                    timed_out=True,
                )
            exit_code = stdout.channel.recv_exit_status()
            return SSHResult(
                exit_code=exit_code,
                stdout=bytes(stdout_buf),
                stderr=bytes(stderr_buf),
                timed_out=False,
            )
        except paramiko.BadHostKeyException as exc:
            raise ValueError("SSH host key changed or mismatch; rejecting") from exc
        except paramiko.SSHException as exc:
            raise ValueError("SSH connection or host authentication failed") from exc
        except OSError as exc:
            raise ValueError("SSH connection or host authentication failed") from exc
        finally:
            try:
                client.close()
            except Exception:
                pass


class HermeticStubTransport:
    """CI-only stub invoking INFRAOPS_SSH_BIN with OpenSSH-compatible argv.

    Speaks OpenSSH-compatible argv to hermetic fakes — never the OpenSSH client.
    """

    def __init__(self, binary: str):
        _forbid_openssh_bin(binary)
        self._binary = binary

    def run(
        self,
        target: SSHTarget,
        command: str,
        *,
        timeout: float,
        cancel_event: Optional[threading.Event] = None,
        output_limit: Optional[int] = None,
    ) -> SSHResult:
        alias = target.alias or target.host
        conf = str(target.config_path) if target.config_path else "/dev/null"
        argv = [
            self._binary,
            "-F",
            conf,
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "RequestTTY=no",
            "--",
            alias,
            command,
        ]
        try:
            completed = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
            stdout, stderr = completed.stdout, completed.stderr
            if output_limit is not None:
                stdout = stdout[:output_limit]
                stderr = stderr[:output_limit]
            return SSHResult(
                exit_code=completed.returncode,
                stdout=stdout,
                stderr=stderr,
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or b""
            err = exc.stderr or b""
            if output_limit is not None:
                out, err = out[:output_limit], err[:output_limit]
            return SSHResult(exit_code=None, stdout=out, stderr=err, timed_out=True)


def get_ssh_transport() -> SSHTransport:
    hermetic = hermetic_ssh_bin()
    if hermetic is not None:
        return HermeticStubTransport(hermetic)
    return ParamikoSSHTransport()


def run_ssh(
    target: SSHTarget,
    command: str,
    *,
    timeout: float,
    cancel_event: Optional[threading.Event] = None,
    output_limit: Optional[int] = None,
) -> SSHResult:
    return get_ssh_transport().run(
        target,
        command,
        timeout=timeout,
        cancel_event=cancel_event,
        output_limit=output_limit,
    )


def run_ssh_alias(
    config_path: Path,
    alias: str,
    command: str,
    *,
    timeout: float,
    cancel_event: Optional[threading.Event] = None,
    output_limit: Optional[int] = None,
) -> SSHResult:
    hermetic = hermetic_ssh_bin()
    if hermetic is not None:
        # Hermetic stubs parse argv alias; config may be minimal (Host *).
        target = SSHTarget(
            host=alias,
            port=22,
            username="hermetic",
            identity_file=Path("/dev/null"),
            known_hosts_file=Path("/dev/null"),
            config_path=Path(config_path),
            alias=alias,
        )
        return HermeticStubTransport(hermetic).run(
            target,
            command,
            timeout=timeout,
            cancel_event=cancel_event,
            output_limit=output_limit,
        )
    target = parse_ssh_config_alias(Path(config_path), alias)
    return ParamikoSSHTransport().run(
        target,
        command,
        timeout=timeout,
        cancel_event=cancel_event,
        output_limit=output_limit,
    )


def completed_process_view(result: SSHResult):
    """shim matching subprocess.CompletedProcess attrs used by agent callers."""
    return subprocess.CompletedProcess(
        args=["paramiko-ssh"],
        returncode=255 if result.timed_out or result.exit_code is None else int(result.exit_code),
        stdout=result.stdout_text,
        stderr=result.stderr_text,
    )


# Platform markers for compat tests (documentation + isinstance checks).
SSH_COMPAT_PROFILES: Mapping[str, Mapping[str, object]] = {
    "mikrotik_routeros": {
        "kind": "routeros_cli",
        "shell": False,
        "notes": "RouterOS remote commands via exec_command; no interactive shell",
    },
    "linux_ubuntu": {
        "kind": "enrolled_ssh",
        "shell": False,
        "notes": "systemd/host helpers; BatchMode equivalent",
    },
    "qnap": {
        "kind": "managed_ssh",
        "shell": False,
        "notes": "QNAP/generic managed SSH reads/commands",
    },
    "remote_site_agents": {
        "kind": "http_hmac",
        "shell": False,
        "notes": "Remote site agents are HTTP — not SSH; transport unused",
    },
    "ssh_monitoring": {
        "kind": "diagnostic_read",
        "shell": False,
        "notes": "NUC/RouterOS diagnostic reads",
    },
    "ssh_recovery": {
        "kind": "executor_rpc",
        "shell": False,
        "notes": "Isolated recovery executor fencing + e-stop gated writes",
    },
    "backup_config_ops": {
        "kind": "export_read",
        "shell": False,
        "notes": "RouterOS /export and switch backups via read path",
    },
}
