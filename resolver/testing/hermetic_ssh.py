"""Hermetic SSH stub — CI/lab only; not a production transport.

Moved out of ``resolver.ssh_transport`` (INT-004 hardening) so production
application modules do not embed test fakes. Production path remains Paramiko.
"""
from __future__ import annotations

import subprocess
import threading
from typing import Optional

from resolver.ssh_transport import (
    SSHResult,
    SSHTarget,
    _forbid_openssh_bin,
)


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
        del cancel_event  # cancel not supported for hermetic subprocess stubs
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
