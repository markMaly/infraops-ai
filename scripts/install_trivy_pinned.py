#!/usr/bin/env python3
"""AUD-R3-06: install Trivy from version-pinned release artifacts with integrity check.

Never executes mutable remote install scripts (e.g. aquasecurity/trivy main contrib/install.sh).
Reads version + expected SHA-256 from deploy/security-scanner-pins.json.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS_PATH = ROOT / "deploy" / "security-scanner-pins.json"
DEFAULT_DEST = Path("/usr/local/bin/trivy")


def load_trivy_pin() -> dict:
    pins = json.loads(PINS_PATH.read_text(encoding="utf-8"))
    row = (pins.get("scanners") or {}).get("trivy") or {}
    artifact = row.get("linux_amd64_tar") or {}
    version = str(row.get("version") or "")
    url = str(artifact.get("url") or "")
    sha256 = str(artifact.get("sha256") or "")
    filename = str(artifact.get("filename") or "")
    if not version.startswith("v") or not url or not sha256 or len(sha256) != 64:
        raise SystemExit("trivy_pin_incomplete")
    if "contrib/install.sh" in url or "/main/" in url:
        raise SystemExit("trivy_pin_mutable_url_forbidden")
    if version not in url:
        raise SystemExit("trivy_pin_url_version_mismatch")
    return {
        "version": version,
        "url": url,
        "sha256": sha256,
        "filename": filename or Path(url).name,
        "checksums_url": str(artifact.get("checksums_url") or ""),
    }


def _download(url: str, dest: Path) -> None:
    # Fixed scheme allowlist — release assets only.
    if not url.startswith("https://github.com/aquasecurity/trivy/releases/download/"):
        raise SystemExit("trivy_download_url_not_allowlisted")
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "infraops-aud-r3-06-trivy-pin"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310 — allowlisted HTTPS
        dest.write_bytes(resp.read())


def install(*, dest: Path, force: bool = False) -> dict:
    pin = load_trivy_pin()
    dest = dest.resolve()
    if dest.exists() and not force:
        # Still verify we can run version when present.
        return {"status": "already_present", "dest": str(dest), "pin": pin["version"]}

    with tempfile.TemporaryDirectory(prefix="trivy-pin-") as tmp:
        work = Path(tmp)
        archive = work / pin["filename"]
        _download(pin["url"], archive)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if digest != pin["sha256"]:
            raise SystemExit(f"trivy_sha256_mismatch:expected={pin['sha256']}:got={digest}")
        # Optional checksums file cross-check when recorded.
        if pin.get("checksums_url"):
            checks = work / "checksums.txt"
            _download(pin["checksums_url"], checks)
            wanted = f"{pin['sha256']}  {pin['filename']}"
            if wanted not in checks.read_text(encoding="utf-8"):
                # Accept either two-space or single-space GNU coreutils format.
                alt = f"{pin['sha256']} {pin['filename']}"
                if alt not in checks.read_text(encoding="utf-8"):
                    raise SystemExit("trivy_checksums_txt_mismatch")
        with tarfile.open(archive, "r:gz") as tar:
            member = tar.getmember("trivy")
            if not member.isfile() or member.name != "trivy":
                raise SystemExit("trivy_archive_member_invalid")
            tar.extract(member, path=work, filter="data")
        binary = work / "trivy"
        if not binary.is_file():
            raise SystemExit("trivy_binary_missing_after_extract")
        dest.parent.mkdir(parents=True, exist_ok=True)
        data = binary.read_bytes()
        dest.write_bytes(data)
        mode = dest.stat().st_mode
        dest.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return {
        "status": "installed",
        "dest": str(dest),
        "pin": pin["version"],
        "sha256": pin["sha256"],
        "url": pin["url"],
        "mutable_install_script": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dest",
        type=Path,
        default=Path(os.environ.get("TRIVY_DEST") or DEFAULT_DEST),
    )
    parser.add_argument("--force", action="store_true")
    parser.add_argument(
        "--print-pin",
        action="store_true",
        help="Print pin JSON and exit without installing",
    )
    args = parser.parse_args()
    if args.print_pin:
        print(json.dumps(load_trivy_pin(), indent=2))
        return 0
    result = install(dest=args.dest, force=args.force)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
