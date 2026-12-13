#!/usr/bin/env python3
"""Capture main vs branch UI screenshots for independent acceptance (SIMULATED mock).

Outputs under INFRAOPS_UI_GALLERY (default: ./artifacts/pr19-ui-acceptance-gallery):
  main/{desktop,iphone,ipad}/*.png
  pr19/{desktop,iphone,ipad}/*.png
  manifest.json

Data is hermetic fixture evidence — not live NUC / physical infrastructure.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

REPO = Path(__file__).resolve().parents[1]
OUT = Path(os.environ.get("INFRAOPS_UI_GALLERY", str(REPO / "artifacts" / "pr19-ui-acceptance-gallery")))
MAIN_ROOT = Path(os.environ.get("INFRAOPS_UI_MAIN_ROOT", "/tmp/ui-gallery-main"))
PR_ROOT = Path(os.environ.get("INFRAOPS_UI_PR_ROOT", "/tmp/ui-gallery-pr19"))
MAIN_REF = os.environ.get("INFRAOPS_UI_MAIN_REF", "origin/main")

VIEWPORTS = {
    "iphone": {"width": 390, "height": 844, "is_mobile": True, "has_touch": True},
    "ipad": {"width": 768, "height": 1024, "is_mobile": True, "has_touch": True},
    "desktop": {"width": 1440, "height": 900, "is_mobile": False, "has_touch": False},
}

# Primary SPA routes + important secondary surfaces named in audit round 2 §C.
PAGES = [
    "home",
    "infrastructure",
    "topology",
    "incidents",
    "jarvis",
    "automations",
    "monitoring",
    "smarthome",
    "network",
    "integrations",
    "deployment",
    "settings",
    "approvals",
    "more",
]


def tip_sha() -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"], text=True
        ).strip()
    except Exception:
        return "unknown"


def prepare_trees() -> None:
    if MAIN_ROOT.exists():
        shutil.rmtree(MAIN_ROOT)
    MAIN_ROOT.mkdir(parents=True)
    # Extract main UI tree; fall back to empty marker if archive fails.
    try:
        archive = subprocess.check_output(["git", "-C", str(REPO), "archive", MAIN_REF, "ui"])
        subprocess.run(["tar", "-x", "-C", str(MAIN_ROOT)], input=archive, check=True)
    except Exception as exc:
        raise SystemExit(f"failed to archive {MAIN_REF}:ui — {exc}") from exc
    (MAIN_ROOT / "scripts").mkdir(exist_ok=True)
    shutil.copy2(REPO / "scripts" / "ui_mock_server.py", MAIN_ROOT / "scripts" / "ui_mock_server.py")
    if not (MAIN_ROOT / "ui" / "index.html").is_file():
        raise SystemExit("main UI missing after archive")

    if PR_ROOT.exists():
        shutil.rmtree(PR_ROOT)
    PR_ROOT.mkdir(parents=True)
    shutil.copytree(REPO / "ui", PR_ROOT / "ui")
    (PR_ROOT / "scripts").mkdir()
    shutil.copy2(REPO / "scripts" / "ui_mock_server.py", PR_ROOT / "scripts" / "ui_mock_server.py")


def start_server(root: Path, port: int):
    code = f"""
from pathlib import Path
import importlib.util, time
spec = importlib.util.spec_from_file_location('ui_mock_server', {str(root / 'scripts' / 'ui_mock_server.py')!r})
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.ROOT = Path({str(root)!r})
m.UI = m.ROOT / 'ui'
srv, base = m.start_mock_server('127.0.0.1', {port})
print('READY', base, flush=True)
while True:
    time.sleep(3600)
"""
    proc = subprocess.Popen(
        [sys.executable, "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    deadline = time.time() + 25
    base = None
    buf: list[str] = []
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line and proc.poll() is not None:
            break
        buf.append(line)
        if line.startswith("READY "):
            base = line.split(" ", 1)[1].strip()
            break
    if not base:
        raise RuntimeError(f"server failed port={port} out={''.join(buf)}")
    return proc, base


def _goto_route(page, base: str, route: str) -> None:
    try:
        page.evaluate(
            "(r) => { if (typeof navigate === 'function') return navigate(r); location.hash = r; }",
            route,
        )
    except Exception:
        page.goto(f"{base}/#{route}", wait_until="domcontentloaded")
    page.wait_for_timeout(750)


def capture(base: str, out_root: Path, label: str) -> dict:
    findings: dict = {
        "label": label,
        "data": "SIMULATED mock fixtures — not live infrastructure / NUC",
        "console_errors": [],
        "failed_requests": [],
        "pages": [],
    }
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        for vp_name, vp in VIEWPORTS.items():
            dest = out_root / vp_name
            dest.mkdir(parents=True, exist_ok=True)
            context = browser.new_context(
                viewport={"width": vp["width"], "height": vp["height"]},
                is_mobile=vp["is_mobile"],
                has_touch=vp["has_touch"],
                color_scheme="light",
            )
            page = context.new_page()

            def on_console(msg, viewport=vp_name):
                if msg.type == "error":
                    findings["console_errors"].append(
                        {"text": msg.text, "viewport": viewport}
                    )

            def on_response(res, viewport=vp_name):
                if res.status >= 400 and "favicon" not in res.url and "service-worker" not in res.url:
                    findings["failed_requests"].append(
                        {"url": res.url, "status": res.status, "viewport": viewport}
                    )

            page.on("console", on_console)
            page.on("response", on_response)

            page.goto(f"{base}/#home", wait_until="domcontentloaded")
            page.wait_for_timeout(900)

            for route in PAGES:
                _goto_route(page, base, route)
                path = dest / f"{route}.png"
                page.screenshot(path=str(path), full_page=True)
                findings["pages"].append(str(path.relative_to(OUT)))

            # Loading / skeleton: navigate mid-flight capture
            page.evaluate(
                "() => { const m=document.getElementById('main'); if(m){ m.replaceChildren(); m.innerHTML='<div class=skeleton-page><div class=skeleton-card></div></div>'; } }"
            )
            page.wait_for_timeout(200)
            page.screenshot(path=str(dest / "loading-skeleton.png"), full_page=True)
            findings["pages"].append(str((dest / "loading-skeleton.png").relative_to(OUT)))

            # Degraded / error: force failed health then reload home
            page.route(
                "**/health",
                lambda route: route.fulfill(
                    status=503,
                    content_type="application/json",
                    body='{"status":"unavailable","error":"SIMULATED degraded"}',
                ),
            )
            _goto_route(page, base, "home")
            page.wait_for_timeout(900)
            page.screenshot(path=str(dest / "degraded-health.png"), full_page=True)
            findings["pages"].append(str((dest / "degraded-health.png").relative_to(OUT)))
            page.unroute("**/health")

            # Login / password gate (session denied)
            page.route(
                "**/auth/session",
                lambda route: route.fulfill(
                    status=401,
                    content_type="application/json",
                    body='{"authenticated":false,"error":"not authenticated"}',
                ),
            )
            page.goto(f"{base}/#home", wait_until="domcontentloaded")
            page.wait_for_timeout(800)
            page.screenshot(path=str(dest / "login-gate.png"), full_page=True)
            findings["pages"].append(str((dest / "login-gate.png").relative_to(OUT)))
            # Password field presence shot if rendered
            if page.locator('input[type="password"]').count():
                page.screenshot(path=str(dest / "login-password.png"), full_page=True)
                findings["pages"].append(str((dest / "login-password.png").relative_to(OUT)))
            page.unroute("**/auth/session")

            # Offline shell
            page.goto(f"{base}/offline.html", wait_until="domcontentloaded")
            page.wait_for_timeout(400)
            page.screenshot(path=str(dest / "offline.png"), full_page=True)
            findings["pages"].append(str((dest / "offline.png").relative_to(OUT)))

            context.close()
        browser.close()
    return findings


def main() -> None:
    prepare_trees()
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    procs = []
    try:
        p_main, base_main = start_server(MAIN_ROOT, 8765)
        procs.append(p_main)
        p_pr, base_pr = start_server(PR_ROOT, 8766)
        procs.append(p_pr)
        main_findings = capture(base_main, OUT / "main", "main")
        pr_findings = capture(base_pr, OUT / "pr19", "pr19")

        def unexpected(findings: dict) -> dict:
            # Intentional degraded-health probe uses HTTP 503 on /health.
            failed = [
                f
                for f in findings.get("failed_requests", [])
                if not (f.get("status") == 503 and str(f.get("url", "")).endswith("/health"))
            ]
            console = [
                c
                for c in findings.get("console_errors", [])
                if "503" not in str(c.get("text", ""))
            ]
            return {"failed_requests": failed, "console_errors": console}

        report = {
            "data_label": "SIMULATED mock fixtures — not live infrastructure / NUC",
            "tip": tip_sha(),
            "main_ref": MAIN_REF,
            "main_base": base_main,
            "pr19_base": base_pr,
            "viewports": list(VIEWPORTS),
            "routes": PAGES,
            "main": main_findings,
            "pr19": pr_findings,
            "unexpected": {"main": unexpected(main_findings), "pr19": unexpected(pr_findings)},
            "notes": [
                "degraded-health.png intentionally forces /health → 503",
                "login-gate.png intentionally forces /auth/session → 401",
                "BUG-FR-021…027 owned by residual sibling — not this UI gallery job",
            ],
        }
        (OUT / "manifest.json").write_text(json.dumps(report, indent=2))
        pngs = list(OUT.rglob("*.png"))
        print(f"gallery={OUT} tip={report['tip']} pngs={len(pngs)}")
        print(
            "pr19 unexpected console",
            len(report["unexpected"]["pr19"]["console_errors"]),
            "failed",
            len(report["unexpected"]["pr19"]["failed_requests"]),
        )
        if len(pngs) < 40:
            raise SystemExit(f"expected >=40 screenshots, got {len(pngs)}")
        if report["unexpected"]["pr19"]["console_errors"] or report["unexpected"]["pr19"]["failed_requests"]:
            raise SystemExit("unexpected PR #19 console errors or failed requests in gallery capture")
    finally:
        for proc in procs:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    main()
