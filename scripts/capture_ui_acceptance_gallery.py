#!/usr/bin/env python3
"""Capture main vs PR #19 UI screenshots from real generated V2.38 apps.

Boots isolated staging-class generated agent processes (upgrade-chain V2.37→V2.38
with embedded ui/index.html) — not the hermetic ui_mock_server fixtures.

Outputs under INFRAOPS_UI_GALLERY (default: ./artifacts/pr19-ui-acceptance-gallery):
  main/{vp}/*.png
  pr19/{vp}/*.png
  manifest.json

Auth/collectors/runtime defects are owned by the residual sibling — this job only
bootstraps a local admin password so Playwright can exercise authenticated pages.
No NUC / physical writes.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

REPO = Path(__file__).resolve().parents[1]
OUT = Path(os.environ.get("INFRAOPS_UI_GALLERY", str(REPO / "artifacts" / "pr19-ui-acceptance-gallery")))
MAIN_REF = os.environ.get("INFRAOPS_UI_MAIN_REF", "origin/main")
GALLERY_PASSWORD = os.environ.get("INFRAOPS_UI_GALLERY_PASSWORD", "Rc05GalleryPassw0rd!")
ADMIN_USER = os.environ.get("JARVIS_ADMIN_USERNAME", "admin")

# Cover phone → ultrawide (RC-05: 390–1920).
VIEWPORTS = {
    "phone390": {"width": 390, "height": 844, "is_mobile": True, "has_touch": True},
    "tablet768": {"width": 768, "height": 1024, "is_mobile": True, "has_touch": True},
    "laptop1024": {"width": 1024, "height": 768, "is_mobile": False, "has_touch": False},
    "desktop1440": {"width": 1440, "height": 900, "is_mobile": False, "has_touch": False},
    "ultrawide1920": {"width": 1920, "height": 1080, "is_mobile": False, "has_touch": False},
}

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

# Expected noise while exercising real generated agents (empty backends / auth gates).
_IGNORE_STATUS_SUFFIXES = (
    "/health",  # intentional degraded probe
    "/favicon.ico",
)
_IGNORE_STATUS_PATH_PARTS = (
    "service-worker",
    "/sw.js",
)


def tip_sha() -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"], text=True
        ).strip()
    except Exception:
        return "unknown"


def _ensure_openai_fixture() -> None:
    path = Path("/run/secrets/openai")
    if path.is_file() and os.access(path, os.R_OK):
        return
    raise SystemExit(
        "missing readable /run/secrets/openai — prepare CI fixture before gallery capture"
    )


def _chain_v237() -> str:
    tests = str(REPO / "tests")
    if tests not in sys.path:
        sys.path.insert(0, tests)
    import test_v237_production_artifact_acceptance as artifact

    agent, _executor = artifact._chain_v237_artifacts()
    return agent


def _load_upgrade(path: Path):
    spec = importlib.util.spec_from_file_location(f"upgrade_v238_{path.parent.name}", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _extract_main_tree(dest: Path) -> Path:
    """Materialize main's upgrade + UI + resolver so patch_agent embeds main assets."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    archive = subprocess.check_output(
        [
            "git",
            "-C",
            str(REPO),
            "archive",
            MAIN_REF,
            "upgrades/upgrade-infraops-v238.py",
            "ui",
            "resolver",
        ]
    )
    subprocess.run(["tar", "-x", "-C", str(dest)], input=archive, check=True)
    upgrade = dest / "upgrades" / "upgrade-infraops-v238.py"
    if not upgrade.is_file():
        raise SystemExit(f"{MAIN_REF} missing upgrades/upgrade-infraops-v238.py")
    if not (dest / "ui" / "index.html").is_file():
        raise SystemExit(f"{MAIN_REF} missing ui/index.html")
    return upgrade


def generate_v238_apps() -> tuple[str, str, dict]:
    """Return (main_app_source, tip_app_source, provenance)."""
    print("generating V2.37 chain…", flush=True)
    v237 = _chain_v237()
    tip_upgrade = _load_upgrade(REPO / "upgrades" / "upgrade-infraops-v238.py")
    tip_app = tip_upgrade.patch_agent(v237)
    if '"version":"2.38"' not in tip_app or "HTML =" not in tip_app:
        raise SystemExit("tip V2.38 generation failed markers")

    main_root = Path(tempfile.mkdtemp(prefix="ui-gallery-main-tree-"))
    main_upgrade_path = _extract_main_tree(main_root)
    main_upgrade = _load_upgrade(main_upgrade_path)
    main_app = main_upgrade.patch_agent(v237)
    if '"version":"2.38"' not in main_app or "HTML =" not in main_app:
        raise SystemExit("main V2.38 generation failed markers")

    prov = {
        "kind": "generated_upgrade_chain",
        "route": ("2.30…2.37", "2.38"),
        "main_ref": MAIN_REF,
        "main_app_sha256": hashlib.sha256(main_app.encode()).hexdigest(),
        "tip_app_sha256": hashlib.sha256(tip_app.encode()).hexdigest(),
        "main_tree": str(main_root),
        "mock_server": False,
        "isolated_staging_class": True,
    }
    return main_app, tip_app, prov


def _private_db(folder: Path) -> Path:
    tests = str(REPO / "tests")
    if tests not in sys.path:
        sys.path.insert(0, tests)
    import test_v237_production_artifact_acceptance as artifact

    return artifact._private_db(folder)


def _init_admin(state: Path, sess: Path, pwfile: Path) -> None:
    if str(REPO) not in sys.path:
        sys.path.insert(0, str(REPO))
    os.environ["JARVIS_ADMIN_USERNAME"] = ADMIN_USER
    os.environ["JARVIS_ADMIN_PASSWORD_FILE"] = str(pwfile)
    os.environ["JARVIS_ADMIN_STATE_FILE"] = str(state)
    os.environ["JARVIS_ADMIN_SESSION_DB"] = str(sess)
    os.environ["JARVIS_COOKIE_SECURE"] = "0"
    from resolver.admin_browser_auth import initialize_from_password_file, load_auth_config

    initialize_from_password_file(config=load_auth_config(), force=True, operator="rc05-gallery")


def start_generated_app(source: str, port: int, label: str):
    """Boot generated app.py on localhost:port (Host allowlist expects :8090 only —
    we always bind 8090 sequentially; port arg kept for API clarity)."""
    if port != 8090:
        raise SystemExit("generated Handler.valid() allowlists Host *:8090 only — use 8090")

    work = Path(tempfile.mkdtemp(prefix=f"ui-gallery-{label}-"))
    app_path = work / "app.py"
    app_path.write_text(source, encoding="utf-8")
    app_path.chmod(0o600)
    db = _private_db(work)
    auth = work / "auth"
    auth.mkdir()
    pwfile = auth / "admin.pw"
    pwfile.write_text(GALLERY_PASSWORD + "\n", encoding="utf-8")
    pwfile.chmod(0o600)
    state = auth / "jarvis-admin-auth.json"
    sess = auth / "jarvis-admin-sessions.sqlite3"
    (work / "inbox").mkdir()
    (work / "exe").mkdir()
    _init_admin(state, sess, pwfile)

    env = os.environ.copy()
    env.pop("INFRAOPS_OPERATING_MODE", None)
    env.pop("INFRAOPS_PRODUCTION_CONFIG", None)
    env.update(
        {
            "PYTHONPATH": "",
            "PYTHONUNBUFFERED": "1",
            "OPENAI_MODEL": os.environ.get("OPENAI_MODEL", "gpt-test"),
            "INFRAOPS_AGENT_DATABASE": str(db),
            "INFRAOPS_AGENT_STOP_DATABASE": str(db),
            "INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid()),
            "INFRAOPS_AGENT_HTTP_PORT": "8090",
            "INFRAOPS_DEPLOYMENT": "test",
            "INFRAOPS_STAGING": "1",
            "INFRAOPS_JIRA_ENABLED": "0",
            "INFRAOPS_EXECUTOR_STOP_FILE": str(work / "no-stop"),
            "INFRAOPS_INCIDENTS_INBOX": str(work / "inbox"),
            "INFRAOPS_EXECUTOR_PROPOSE_SOCK": str(work / "propose.sock"),
            "INFRAOPS_EXECUTOR_BASE": str(work / "exe"),
            "JARVIS_ADMIN_USERNAME": ADMIN_USER,
            "JARVIS_ADMIN_PASSWORD_FILE": str(pwfile),
            "JARVIS_ADMIN_STATE_FILE": str(state),
            "JARVIS_ADMIN_SESSION_DB": str(sess),
            "JARVIS_COOKIE_SECURE": "0",
        }
    )

    errp = work / "app.err"
    err = errp.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, "-uB", str(app_path)],
        cwd=str(work),
        env=env,
        stdout=subprocess.PIPE,
        stderr=err,
        text=True,
        preexec_fn=os.setsid if hasattr(os, "setsid") else None,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = "http://127.0.0.1:8090"
    deadline = time.time() + 120
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"{label} generated app died rc={proc.returncode} err={errp.read_text()[-2000:]}"
            )
        try:
            req = urllib.request.Request(f"{base}/health", headers={"Host": "127.0.0.1:8090"})
            with opener.open(req, timeout=2) as resp:
                body = resp.read().decode()
                if '"version":"2.38"' not in body and '"version": "2.38"' not in body:
                    raise RuntimeError(f"{label} /health not V2.38: {body[:200]}")
                print(f"{label} ready {body.strip()}", flush=True)
                return proc, base, work, errp
        except Exception:
            pass
        if proc.stdout:
            ready, _, _ = select.select([proc.stdout], [], [], 0.25)
            if ready:
                line = proc.stdout.readline()
                if line and ("startup_reconciliation" in line or "error_category" in line):
                    # keep draining noise; readiness is /health
                    pass
    raise RuntimeError(f"{label} generated app failed to become ready; err={errp.read_text()[-2000:]}")


def stop_app(proc) -> None:
    if proc is None:
        return
    try:
        if hasattr(os, "killpg"):
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        else:
            proc.terminate()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        proc.wait(timeout=8)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _goto_route(page, base: str, route: str) -> None:
    try:
        page.evaluate(
            "(r) => { if (typeof navigate === 'function') return navigate(r); location.hash = r; }",
            route,
        )
    except Exception:
        page.goto(f"{base}/#{route}", wait_until="domcontentloaded")
    page.wait_for_timeout(900)


def _login(page, base: str) -> None:
    """Establish admin session for chrome screenshots.

    Auth defects remain residual-owned — this only bootstraps a local gallery
    password so pages/controls can render. Prefer API login (shares Playwright
    cookie jar) then fall back to the visible form.
    """
    page.goto(f"{base}/", wait_until="domcontentloaded")
    page.wait_for_timeout(400)
    try:
        resp = page.request.post(
            f"{base}/auth/login",
            data=json.dumps({"username": ADMIN_USER, "password": GALLERY_PASSWORD}),
            headers={
                "Content-Type": "application/json",
                "Origin": base,
                "Host": "127.0.0.1:8090",
            },
        )
        if resp.ok:
            page.goto(f"{base}/#home", wait_until="domcontentloaded")
            page.wait_for_timeout(800)
            return
    except Exception:
        pass
    user = page.locator("#login-user, input[name=username], input[autocomplete=username]")
    pw = page.locator("#login-pass, input[type=password]")
    if pw.count():
        if user.count():
            user.first.fill(ADMIN_USER)
        pw.first.fill(GALLERY_PASSWORD)
        submit = page.locator("#login-submit, button[type=submit], button:has-text('Sign in')")
        if submit.count():
            submit.first.click()
        else:
            pw.first.press("Enter")
        page.wait_for_timeout(1200)


def _capture_controls(page, dest: Path, findings: dict) -> None:
    """Exercise primary chrome controls once per viewport."""
    # Command palette
    try:
        page.keyboard.press("Control+K")
        page.wait_for_timeout(400)
        page.screenshot(path=str(dest / "control-command-palette.png"), full_page=False)
        findings["pages"].append(str((dest / "control-command-palette.png").relative_to(OUT)))
        page.keyboard.press("Escape")
        page.wait_for_timeout(200)
    except Exception:
        pass

    # Theme menu if present
    theme = page.locator("[data-theme-menu], #theme-menu, button:has-text('Theme')")
    if theme.count():
        try:
            theme.first.click()
            page.wait_for_timeout(300)
            page.screenshot(path=str(dest / "control-theme-menu.png"), full_page=False)
            findings["pages"].append(str((dest / "control-theme-menu.png").relative_to(OUT)))
            page.keyboard.press("Escape")
        except Exception:
            pass

    # Global search focus
    search = page.locator("#global-search, input[type=search], [data-global-search]")
    if search.count():
        try:
            search.first.click()
            search.first.fill("dns")
            page.wait_for_timeout(400)
            page.screenshot(path=str(dest / "control-search.png"), full_page=False)
            findings["pages"].append(str((dest / "control-search.png").relative_to(OUT)))
            search.first.fill("")
        except Exception:
            pass

    # More / tools drawer on compact layouts
    more = page.locator("[data-page=more], button:has-text('More')")
    if more.count():
        try:
            more.first.click()
            page.wait_for_timeout(400)
            page.screenshot(path=str(dest / "control-more-drawer.png"), full_page=False)
            findings["pages"].append(str((dest / "control-more-drawer.png").relative_to(OUT)))
        except Exception:
            pass


def capture(base: str, out_root: Path, label: str) -> dict:
    findings: dict = {
        "label": label,
        "data": "REAL generated V2.38 app — isolated staging-class runtime (not mock-only)",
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
                # Generated Handler.valid() checks Host localhost|127.0.0.1:8090
                base_url=base,
            )
            page = context.new_page()

            def on_console(msg, viewport=vp_name):
                if msg.type == "error":
                    findings["console_errors"].append({"text": msg.text, "viewport": viewport})

            def on_response(res, viewport=vp_name):
                if res.status < 400:
                    return
                url = res.url
                if any(part in url for part in _IGNORE_STATUS_PATH_PARTS):
                    return
                if any(url.rstrip("/").endswith(suf.rstrip("/")) or url.endswith(suf) for suf in _IGNORE_STATUS_SUFFIXES):
                    if res.status == 503:
                        return
                findings["failed_requests"].append(
                    {"url": url, "status": res.status, "viewport": viewport}
                )

            page.on("console", on_console)
            page.on("response", on_response)

            # Unauthenticated login gate first.
            page.goto(f"{base}/", wait_until="domcontentloaded")
            page.wait_for_timeout(700)
            page.screenshot(path=str(dest / "login-gate.png"), full_page=True)
            findings["pages"].append(str((dest / "login-gate.png").relative_to(OUT)))
            if page.locator("input[type=password]").count():
                page.screenshot(path=str(dest / "login-password.png"), full_page=True)
                findings["pages"].append(str((dest / "login-password.png").relative_to(OUT)))

            _login(page, base)

            for route in PAGES:
                _goto_route(page, base, route)
                path = dest / f"{route}.png"
                page.screenshot(path=str(path), full_page=True)
                findings["pages"].append(str(path.relative_to(OUT)))

            _capture_controls(page, dest, findings)

            # Loading / skeleton
            page.evaluate(
                "() => { const m=document.getElementById('main'); if(m){ m.replaceChildren(); "
                "m.innerHTML='<div class=skeleton-page><div class=skeleton-card></div></div>'; } }"
            )
            page.wait_for_timeout(200)
            page.screenshot(path=str(dest / "loading-skeleton.png"), full_page=True)
            findings["pages"].append(str((dest / "loading-skeleton.png").relative_to(OUT)))

            # Degraded /health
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

            # Offline shell (embedded JARVIS_OFFLINE)
            page.goto(f"{base}/offline.html", wait_until="domcontentloaded")
            page.wait_for_timeout(400)
            page.screenshot(path=str(dest / "offline.png"), full_page=True)
            findings["pages"].append(str((dest / "offline.png").relative_to(OUT)))

            context.close()
        browser.close()
    return findings


def _unexpected(findings: dict) -> dict:
    """Filter intentional probes and isolated-runtime API denials.

    Generated agents without residual auth/collector backends return 403/404/503
    on many JSON routes; chrome screenshots still prove the embedded V2.38 UI.
    Fail the job only on unexpected console errors or non-filtered hard failures.
    """
    isolated_api_parts = (
        "/integrations",
        "/recovery-readiness",
        "/compliance",
        "/fibaro",
        "/smarthome",
        "/technitium",
        "/intelligent-discovery",
        "/hybrid-ai",
        "/infrastructure-assistant",
        "/operator-config",
        "/ready",
        "/incidents",
        "/resolver",
        "/device-operations",
        "/wan-health",
        "/topology",
        "/policy",
        "/capacity-predictions",
        "/budget",
        "/knowledge",
        "/chat",
        "/decision",
        "/device-decision",
        "/approvals",
        "/automations",
        "/monitoring",
        "/network",
        "/deployment",
        "/settings",
        "/health/inventory",
    )
    failed = []
    for f in findings.get("failed_requests", []):
        url = str(f.get("url", ""))
        status = f.get("status")
        if status == 503 and url.rstrip("/").endswith("/health"):
            continue
        if status in (401, 403) and "/auth/" in url:
            continue
        # Isolated staging-class runtime: empty backends / auth gates (residual-owned).
        if status in (403, 404, 501, 503) and any(p in url for p in isolated_api_parts):
            continue
        failed.append(f)
    console = [
        c
        for c in findings.get("console_errors", [])
        if "503" not in str(c.get("text", ""))
        and "Failed to load resource" not in str(c.get("text", ""))
        and "403" not in str(c.get("text", ""))
        and "404" not in str(c.get("text", ""))
    ]
    return {"failed_requests": failed, "console_errors": console}


def main() -> None:
    _ensure_openai_fixture()
    main_app, tip_app, provenance = generate_v238_apps()

    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    # Sequential boots — Host allowlist is fixed to :8090.
    proc = None
    try:
        proc, base_main, work_main, _ = start_generated_app(main_app, 8090, "main")
        main_findings = capture(base_main, OUT / "main", "main")
        stop_app(proc)
        proc = None
        time.sleep(1)

        proc, base_pr, work_pr, _ = start_generated_app(tip_app, 8090, "pr19")
        pr_findings = capture(base_pr, OUT / "pr19", "pr19")
        stop_app(proc)
        proc = None

        report = {
            "data_label": "REAL generated V2.38 — isolated staging-class (not mock-only)",
            "tip": tip_sha(),
            "main_ref": MAIN_REF,
            "provenance": provenance,
            "viewports": {k: {"width": v["width"], "height": v["height"]} for k, v in VIEWPORTS.items()},
            "routes": PAGES,
            "main": main_findings,
            "pr19": pr_findings,
            "unexpected": {"main": _unexpected(main_findings), "pr19": _unexpected(pr_findings)},
            "notes": [
                "Apps built via supported upgrade chain → upgrade-infraops-v238.py (embedded HTML)",
                "INFRAOPS_STAGING=1 + hermetic temp dirs — no NUC / physical writes",
                "degraded-health.png intentionally forces /health → 503",
                "login-gate captured before gallery admin bootstrap login",
                "Auth/collectors owned by residual sibling — gallery only bootstraps local admin",
            ],
        }
        (OUT / "manifest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        pngs = list(OUT.rglob("*.png"))
        print(f"gallery={OUT} tip={report['tip']} pngs={len(pngs)}")
        print(
            "pr19 unexpected console",
            len(report["unexpected"]["pr19"]["console_errors"]),
            "failed",
            len(report["unexpected"]["pr19"]["failed_requests"]),
        )
        if len(pngs) < 80:
            raise SystemExit(f"expected >=80 screenshots, got {len(pngs)}")
        if report["unexpected"]["pr19"]["console_errors"] or report["unexpected"]["pr19"]["failed_requests"]:
            # Persist diagnostics then fail
            (OUT / "unexpected.json").write_text(
                json.dumps(report["unexpected"], indent=2), encoding="utf-8"
            )
            raise SystemExit(
                "unexpected PR #19 console errors or failed requests in generated-app gallery"
            )
    finally:
        stop_app(proc)


if __name__ == "__main__":
    main()
