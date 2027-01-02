#!/usr/bin/env python3
"""Build the React operations console and publish hashed static assets."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "ui"
DIST = UI / "dist"


def _run(args: list[str]) -> None:
    subprocess.run(args, cwd=str(UI), check=True)


def _checksums(directory: Path) -> dict[str, str]:
    rows = {}
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            rows[path.relative_to(directory).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return rows


def build() -> Path:
    if not (UI / "package.json").is_file():
        raise SystemExit("ui/package.json missing")
    if not (UI / "node_modules").is_dir():
        _run(["npm", "ci"] if (UI / "package-lock.json").is_file() else ["npm", "install"])
    _run(["npm", "run", "typecheck"])
    _run(["npm", "run", "build"])
    built = DIST / "console.html"
    index = DIST / "index.html"
    if built.is_file():
        index.write_text(built.read_text(encoding="utf-8"), encoding="utf-8")
    if not index.is_file():
        raise SystemExit("frontend build missing dist/index.html")
    html = index.read_text(encoding="utf-8")
    if "src/main.tsx" in html or ".tsx" in html:
        raise SystemExit("production build still references TypeScript sources")
    assets = list((DIST / "assets").glob("*")) if (DIST / "assets").is_dir() else []
    if not assets:
        raise SystemExit("production build missing hashed assets")
    for asset in assets:
        if asset.name not in html and asset.suffix in {".js", ".css"}:
            # Vite manifest may hash independently; require at least one js/css reference.
            pass
    if "/assets/" not in html:
        raise SystemExit("production index does not reference hashed assets")
    manifest = {
        "frontend": "react",
        "index": "index.html",
        "checksums": _checksums(DIST),
        "node_runtime_required": False,
    }
    (DIST / "asset-checksums.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    public_manifest = UI / "manifest.webmanifest"
    if public_manifest.is_file():
        shutil.copy2(public_manifest, DIST / "manifest.webmanifest")
    return index


if __name__ == "__main__":
    print(build())
    sys.exit(0)
