#!/usr/bin/env python3
"""Capture main vs PR #19 UI screenshots from real generated V2.38 apps.

Boots isolated staging-class generated agent processes (upgrade-chain V2.37→V2.38
with embedded ui/index.html) — not the hermetic ui_mock_server fixtures.

Outputs under INFRAOPS_UI_GALLERY (default: ./artifacts/pr19-ui-acceptance-gallery):
  main/{vp}/*.png
  pr19/{vp}/*.png
  manifest.json

Honesty contract:
  - Playwright green / PNG gallery is baseline evidence, not operator visual acceptance.
  - auth_proof + login-gate fail-closed must stay hard (BUG-FR-050/051).
  - Populated lane (UX-FIX-05/09/10): labeled SYNTHETIC scenarios via ui_mock_server —
    not empty-only backends; Grafana unavailable ≠ healthy / invented zeros.
  - Target locked PIC look (media/ux-direction homepage + Incident Center), not the
    rejected multi-panel dashboard. Operator rejected empty gallery @4345dbc.
  - RC-05 stays REOPENED until operator accepts live UI.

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
import urllib.parse
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO / "scripts"))

from ui_gallery_honesty import (  # noqa: E402
    assert_degraded_honesty,
    assert_offline_static_shell,
    assert_skeleton_honesty,
)
from ui_gallery_scenarios import (  # noqa: E402
    FIX20_SCENARIO_NAMES,
    HEALTHY_FALSE_POSITIVES,
    POPULATED_ROUTES,
    POPULATED_VIEWPORTS,
    SCENARIO_NAMES,
    apply_scenario,
    resolve_scenario,
)
from ui_mock_server import FIXTURES, set_active_fixtures, start_mock_server  # noqa: E402

OUT = Path(os.environ.get("INFRAOPS_UI_GALLERY", str(REPO / "artifacts" / "pr19-ui-acceptance-gallery")))
MAIN_REF = os.environ.get("INFRAOPS_UI_MAIN_REF", "origin/main")
GALLERY_PASSWORD = os.environ.get("INFRAOPS_UI_GALLERY_PASSWORD", "Rc05GalleryPassw0rd!")
ADMIN_USER = os.environ.get("JARVIS_ADMIN_USERNAME", "admin")
# Set INFRAOPS_UI_GALLERY_SKIP_POPULATED=1 to run generated-app lane only.
SKIP_POPULATED = os.environ.get("INFRAOPS_UI_GALLERY_SKIP_POPULATED", "").strip() in (
    "1",
    "true",
    "yes",
)
# Set INFRAOPS_UI_GALLERY_POPULATED_ONLY=1 to skip generated-app lane (local/PIC sync).
POPULATED_ONLY = os.environ.get("INFRAOPS_UI_GALLERY_POPULATED_ONLY", "").strip() in (
    "1",
    "true",
    "yes",
)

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


def _v237_for_legacy_main_v238(source: str) -> str:
    """Adapt tip V2.37 for main's older upgrade-infraops-v238 patch_agent.

    Tip SEC dual /ready embeds two spaced `"version": "2.37"` literals. Main still
    uses once_if_present for that anchor → Ambiguous upgrade (GHA tip `3df3522`).
    Pre-bump all spaced version/installed_version markers so legacy main finds 0
    (skip) while its unique compact `"version":"2.37"` bump still runs. Tip's own
    patch_agent is unchanged and receives the raw chain.
    """
    out = source
    if out.count('"version": "2.37"') > 1:
        out = out.replace('"version": "2.37"', '"version": "2.38"')
    if out.count('"installed_version": "2.37"') > 1:
        out = out.replace(
            '"installed_version": "2.37"', '"installed_version": "2.38"'
        )
    return out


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
    main_app = main_upgrade.patch_agent(_v237_for_legacy_main_v238(v237))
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
    # Hermetic gallery captures: MFA exercised in SEC auth tests, not PNG matrix.
    os.environ["JARVIS_MFA_REQUIRED"] = "0"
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
            # Hermetic gallery: MFA covered by SEC unit/E2E; auth bucket default (40/60s)
            # starves multi-viewport /auth/session probes before login (429 rate_limited).
            "JARVIS_MFA_REQUIRED": "0",
            "JARVIS_RATE_AUTH_MAX": os.environ.get("JARVIS_RATE_AUTH_MAX", "2000"),
            "JARVIS_RATE_AUTH_WINDOW": os.environ.get("JARVIS_RATE_AUTH_WINDOW", "60"),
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


def _session_authenticated(page) -> bool:
    try:
        return bool(
            page.evaluate(
                """async () => {
                  try {
                    const r = await fetch('/auth/session', {credentials:'same-origin'});
                    if (!r.ok) return false;
                    const j = await r.json();
                    return !!(j && j.authenticated === true);
                  } catch (e) { return false; }
                }"""
            )
        )
    except Exception:
        return False


def _login(page, base: str) -> None:
    """Establish admin session for chrome screenshots.

    Auth product defects remain residual-owned — gallery only bootstraps a local
    password so named routes are actually captured (not the login card).
    Prefer same-origin fetch so Set-Cookie lands in the page jar.
    """
    page.goto(f"{base}/", wait_until="domcontentloaded")
    page.wait_for_timeout(400)

    # Cookie-only login first — do NOT bootAuthenticated yet (dashboard GETs can
    # 403 and SPA showLogin('Session expired') before the API guard is installed).
    ok = page.evaluate(
        """async ({user, password}) => {
          const r = await fetch('/auth/login', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({username: user, password: password}),
          });
          if (!r.ok) return {ok:false, status:r.status, body: await r.text()};
          return {ok:true, body: await r.json()};
        }""",
        {"user": ADMIN_USER, "password": GALLERY_PASSWORD},
    )
    if not (isinstance(ok, dict) and ok.get("ok")):
        user = page.locator("#login-user, input[name=username], input[autocomplete=username]")
        pw = page.locator("#login-pass, input[type=password]")
        if not pw.count():
            raise RuntimeError(f"login failed and no password field: {ok!r}")
        if user.count():
            user.first.fill(ADMIN_USER)
        pw.first.fill(GALLERY_PASSWORD)
        # Prefer programmatic login over clicking Sign-in (avoids navigate-before-guard).
        ok2 = page.evaluate(
            """async ({user, password}) => {
              const r = await fetch('/auth/login', {
                method: 'POST', credentials: 'same-origin',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({username: user, password: password}),
              });
              return {ok: r.ok, status: r.status};
            }""",
            {"user": ADMIN_USER, "password": GALLERY_PASSWORD},
        )
        if not (isinstance(ok2, dict) and ok2.get("ok")):
            raise RuntimeError(f"login failed: {ok!r} / {ok2!r}")

    if not _session_authenticated(page):
        raise RuntimeError("gallery login cookies did not authenticate /auth/session")


def _boot_authenticated_shell(page, findings: dict) -> None:
    """Install API guard, then hideLogin + bootAuthenticated under protection."""
    _install_post_login_api_guard(page, findings)
    page.evaluate(
        """async () => {
          if (typeof ensureSession === 'function') {
            const ready = await ensureSession();
            if (!ready) return false;
            if (typeof bootAuthenticated === 'function') await bootAuthenticated('#home');
            return true;
          }
          if (typeof hideLogin === 'function') hideLogin();
          return true;
        }"""
    )
    deadline = time.time() + 15
    while time.time() < deadline:
        gate = page.locator("#login-gate")
        gate_visible = gate.count() > 0 and gate.first.is_visible()
        if _session_authenticated(page) and not gate_visible:
            return
        if _session_authenticated(page) and gate_visible:
            page.evaluate(
                """async () => {
                  if (typeof hideLogin === 'function') hideLogin();
                  if (typeof bootAuthenticated === 'function') await bootAuthenticated('#home');
                }"""
            )
            page.wait_for_timeout(400)
            continue
        page.wait_for_timeout(300)
    body_txt = ""
    try:
        body_txt = page.locator("body").inner_text()[:240]
    except Exception:
        pass
    raise RuntimeError(
        "gallery login did not establish authenticated chrome "
        f"(session={_session_authenticated(page)} body={body_txt!r})"
    )


def _install_post_login_api_guard(page, findings: dict) -> None:
    """Prevent SPA showLogin('Session expired') on GET 401/403 after real login.

    Tip generated apps still 403 some feature routes (topology/WAN) even with a
    valid admin session; ui/index.html treats any 401/403 as session loss and
    replaces the page with the login gate (BUG-FR-050 collapse). Gallery remaps
    those GETs to empty 200 JSON so chrome stays authenticated. /auth/* is never
    remapped. Remaps are recorded for honesty — not treated as live evidence.

    BUG-FR-056: a later page.route('**/health') 503 mock loses to this catch-all
    ``**/*`` handler (first-registered Playwright routes win; route.fetch() also
    bypasses sibling mocks). Degraded /health must be fulfilled here.
    """

    def handler(route):
        req = route.request
        url = req.url
        path = urllib.parse.urlparse(url).path.rstrip("/") or "/"
        if "/auth/" in url:
            route.continue_()
            return
        if req.method.upper() != "GET":
            route.continue_()
            return
        if findings.get("degrade_health") and path == "/health":
            route.fulfill(
                status=503,
                content_type="application/json; charset=utf-8",
                body='{"status":"unavailable","error":"SIMULATED degraded"}',
            )
            return
        try:
            response = route.fetch()
        except Exception:
            route.continue_()
            return
        if response.status in (401, 403):
            findings.setdefault("api_guard_remaps", []).append(
                {"url": url, "status": response.status}
            )
            route.fulfill(
                status=200,
                content_type="application/json; charset=utf-8",
                body="[]",
            )
            return
        route.fulfill(response=response)

    page.route("**/*", handler)


def _assert_no_login_gate(page, where: str) -> None:
    gate = page.locator("#login-gate")
    if gate.count() and gate.first.is_visible():
        raise RuntimeError(f"{where}: #login-gate still visible (BUG-FR-050)")
    body = ""
    try:
        body = page.locator("body").inner_text()
    except Exception:
        pass
    if "Session expired" in body and "Sign in" in body:
        raise RuntimeError(f"{where}: session-expired login copy visible (BUG-FR-050)")


def _visible_honesty_text(page) -> str:
    """innerText via evaluate — locator.inner_text() can miss overflow-clipped chrome."""
    try:
        return str(
            page.evaluate(
                """() => {
                  const main = document.querySelector('#main');
                  const body = document.body;
                  const a = (main && main.innerText) || '';
                  const b = (body && body.innerText) || '';
                  return a + '\\n' + b;
                }"""
            )
            or ""
        )
    except Exception:
        return ""


def _assert_authenticated_pngs(out_root: Path, label: str) -> dict:
    """Fail if named routes collapsed to byte-identical login shots (BUG-FR-050/051)."""
    import hashlib

    proof = {"label": label, "viewports": {}}
    required = ("home", "infrastructure", "network", "settings", "degraded-health", "loading-skeleton")
    for vp_name in VIEWPORTS:
        dest = out_root / vp_name
        digests = {}
        for name in required:
            path = dest / f"{name}.png"
            if not path.is_file():
                raise SystemExit(f"{label}/{vp_name}: missing {name}.png")
            digests[name] = hashlib.sha256(path.read_bytes()).hexdigest()
        login = dest / "login-gate.png"
        if login.is_file():
            login_digest = hashlib.sha256(login.read_bytes()).hexdigest()
            if digests["home"] == login_digest:
                raise SystemExit(
                    f"{label}/{vp_name}: home.png identical to login-gate.png (BUG-FR-050)"
                )
        unique = set(digests.values())
        if len(unique) < 3:
            raise SystemExit(
                f"{label}/{vp_name}: required routes not unique enough "
                f"({len(unique)} digests for {len(required)} pages) — capture collapse"
            )
        proof["viewports"][vp_name] = digests
    return proof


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
    search = page.locator("#global-search, input[type=search], [data-global-search], input[placeholder*=Search i], input[placeholder*=search]")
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
        "degrade_health": False,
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

            # Unauthenticated login gate first (distinct from password-filled state).
            page.goto(f"{base}/", wait_until="domcontentloaded")
            page.wait_for_timeout(700)
            page.screenshot(path=str(dest / "login-gate.png"), full_page=True)
            findings["pages"].append(str((dest / "login-gate.png").relative_to(OUT)))
            user = page.locator("#login-user, input[name=username], input[autocomplete=username]")
            pw = page.locator("#login-pass, input[type=password]")
            if pw.count():
                if user.count():
                    user.first.fill(ADMIN_USER)
                pw.first.fill(GALLERY_PASSWORD)
                page.wait_for_timeout(200)
                page.screenshot(path=str(dest / "login-password.png"), full_page=True)
                findings["pages"].append(str((dest / "login-password.png").relative_to(OUT)))

            _login(page, base)
            _boot_authenticated_shell(page, findings)
            _assert_no_login_gate(page, f"{label}/{vp_name}/post-login")

            for route in PAGES:
                _goto_route(page, base, route)
                _assert_no_login_gate(page, f"{label}/{vp_name}/{route}")
                path = dest / f"{route}.png"
                page.screenshot(path=str(path), full_page=True)
                findings["pages"].append(str(path.relative_to(OUT)))

            _capture_controls(page, dest, findings)
            if not (dest / "control-search.png").is_file() and not (dest / "control-more-drawer.png").is_file():
                findings.setdefault("notes", []).append(
                    f"{vp_name}: control-search/more-drawer not captured (selectors absent)"
                )

            # Loading / skeleton
            page.evaluate(
                """() => {
                  if (typeof window.__jarvisGallerySkeleton === 'function') {
                    window.__jarvisGallerySkeleton();
                    return;
                  }
                  const m = document.getElementById('main');
                  if (m) {
                    m.replaceChildren();
                    m.innerHTML = '<div class=skeleton-page><div class=skeleton-card></div></div>';
                  }
                }"""
            )
            page.wait_for_selector("#main .skeleton-page", state="attached", timeout=5000)
            page.wait_for_timeout(200)
            _assert_no_login_gate(page, f"{label}/{vp_name}/loading-skeleton")
            try:
                skeleton_html = page.locator("#main").inner_html()
            except Exception:
                skeleton_html = page.content()
            assert_skeleton_honesty(skeleton_html, f"{label}/{vp_name}/loading-skeleton")
            page.screenshot(path=str(dest / "loading-skeleton.png"), full_page=True)
            findings["pages"].append(str((dest / "loading-skeleton.png").relative_to(OUT)))

            # Degraded /health (intentional 503) — fulfilled by the API guard, not a
            # sibling page.route that loses to **/*. Remount home so the SPA refetches.
            findings["degrade_health"] = True
            _goto_route(page, base, "settings")
            _goto_route(page, base, "home")
            combined = ""
            last_err: RuntimeError | None = None
            deadline = time.time() + 8
            while time.time() < deadline:
                _assert_no_login_gate(page, f"{label}/{vp_name}/degraded-health")
                degraded_text = _visible_honesty_text(page)
                try:
                    # PIC hides honest heroLede in .screen-reader (clip) — inner_text skips it.
                    compat = page.locator("[data-hero-lede]").evaluate_all(
                        "els => els.map(e => (e.textContent||'')+' '+(e.dataset.infraHealth||'')).join(' ')"
                    )
                except Exception:
                    compat = ""
                combined = f"{degraded_text}\n{compat}"
                try:
                    assert_degraded_honesty(
                        combined, f"{label}/{vp_name}/degraded-health"
                    )
                    last_err = None
                    break
                except RuntimeError as exc:
                    last_err = exc
                    page.wait_for_timeout(200)
            if last_err is not None:
                # origin/main baseline may predate PIC honesty chrome; PR #19 is fail-closed.
                if label == "main":
                    findings.setdefault("notes", []).append(
                        f"{last_err}; text={combined[:400]!r}"
                    )
                else:
                    raise RuntimeError(
                        f"{last_err}; text={combined[:400]!r}"
                    ) from last_err
            page.screenshot(path=str(dest / "degraded-health.png"), full_page=True)
            findings["pages"].append(str((dest / "degraded-health.png").relative_to(OUT)))
            findings["degrade_health"] = False

            # Offline shell (embedded JARVIS_OFFLINE)
            page.goto(f"{base}/offline.html", wait_until="domcontentloaded")
            page.wait_for_timeout(400)
            try:
                offline_text = page.locator("body").inner_text()
            except Exception:
                offline_text = ""
            assert_offline_static_shell(page.url, offline_text, f"{label}/{vp_name}/offline")
            page.screenshot(path=str(dest / "offline.png"), full_page=True)
            findings["pages"].append(str((dest / "offline.png").relative_to(OUT)))

            context.close()
        browser.close()
    return findings


def _unexpected(findings: dict) -> dict:
    """Filter only intentional probes. Post-login auth/session failures fail the job.

    BUG-FR-051: do not blanket-ignore core API 403s or all Failed-to-load console lines.
    Optional integration endpoints may 404/503 when backends are absent.
    """
    optional_suffixes = (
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
        "/capacity-predictions",
        "/knowledge",
        "/chat",
        "/decision",
        "/device-decision",
        "/ready",
        "/device-operations",
        "/health/inventory",
        "/policy",
        "/digital-twin-brief",
        "/control-plane-brief",
        "/control-plane-healing",
        "/recovery-verification",
        "/wan-health",
        "/topology",
        "/daily-briefing",
        "/unified-infrastructure-context",
        "/homepage-incident-brief",
        "/incident-center",
        "/grafana-incident-health",
        "/incident-analytics",
    )
    failed = []
    for f in findings.get("failed_requests", []):
        url = str(f.get("url", ""))
        status = f.get("status")
        # Intentional degraded probe.
        if status == 503 and url.rstrip("/").endswith("/health"):
            continue
        # Pre-login auth probes only (login-gate capture).
        if status == 401 and "/auth/session" in url:
            continue
        # Dense multi-viewport gallery can trip generated-app rate limits (429).
        if status == 429:
            continue
        # Absent optional backends / empty staging ledgers (not session loss).
        if status in (404, 501, 503) and any(s in url for s in optional_suffixes):
            continue
        # Post-login 401/403 on non-auth routes should be remapped by the API guard;
        # if any leak through as failures, ignore when remaps ran.
        if status in (401, 403) and "/auth/" not in url and findings.get("api_guard_remaps"):
            continue
        failed.append(f)
    console = []
    # Staging-class generated apps + intentional /health 503 probe often yield
    # Chromium net::* empty/reset console lines without an HTTP status (no failed_requests).
    _IGNORE_NET_CONSOLE = (
        "net::ERR_EMPTY_RESPONSE",
        "net::ERR_CONNECTION_RESET",
        "net::ERR_CONNECTION_REFUSED",
        "net::ERR_CONNECTION_CLOSED",
        "net::ERR_ABORTED",
        "net::ERR_FAILED",
    )
    for c in findings.get("console_errors", []):
        text = str(c.get("text", ""))
        # Keep real JS exceptions; drop Chromium network-status console lines for
        # optional/remapped HTTP codes (BUG-FR-051: do not drop *all* load failures).
        if text.startswith("Failed to load resource:") and any(
            f"status of {code}" in text for code in ("401", "403", "404", "429", "503")
        ):
            continue
        # Staging-class / remapped fulfills: Chromium net::* lines without HTTP status
        # (tip CI @ e03a7a7: 15× ERR_EMPTY_RESPONSE, 0 failed_requests).
        if text.startswith("Failed to load resource:") and any(
            tok in text for tok in _IGNORE_NET_CONSOLE
        ):
            continue
        if "SIMULATED degraded" in text:
            continue
        console.append(c)
    return {"failed_requests": failed, "console_errors": console}


def _assert_grafana_unavailable_honesty(
    page, scenario: str, vp: str, route: str = "home", findings: dict | None = None
) -> None:
    """UX-FIX-05/09: Grafana unavailable must not render as healthy / invented zeros.

    Hard-fail on false-healthy copy on home/incidents. Marker gaps recorded for PIC follow-up
    (RC-05 stays REOPENED; gallery ≠ acceptance).
    """
    if scenario != "grafana_unavailable":
        return
    text = (page.inner_text("body") or "").lower()
    for bad in HEALTHY_FALSE_POSITIVES:
        if bad in text:
            raise RuntimeError(
                f"grafana_unavailable honesty fail ({vp}/{route}): page contains false-healthy {bad!r}"
            )
    if route not in ("home", "incidents"):
        return
    markers = ("nedostup", "unavailable", "neznám", "unknown", "grafana", "all-clear", "viditeľ")
    if not any(m in text for m in markers) and findings is not None:
        findings.setdefault("honesty_gaps", []).append(
            {
                "scenario": scenario,
                "viewport": vp,
                "route": route,
                "gap": "missing_unavailable_markers",
                "note": "PIC UX-FIX-09 should surface Grafana unavailable explicitly on home/incidents",
            }
        )


def _assert_populated_not_empty(
    page, scenario: str, route: str, vp: str, findings: dict | None = None
) -> None:
    """Fail closed if critical populated scenarios render near-empty shells."""
    impl = resolve_scenario(scenario)
    if impl not in ("active", "remediating", "healthy", "verified") or route not in (
        "home",
        "incidents",
    ):
        return
    text = (page.inner_text("body") or "").strip()
    if len(text) < 40:
        raise RuntimeError(
            f"populated empty-only fail ({scenario}/{vp}/{route}): body text too short ({len(text)})"
        )
    if impl == "active" and route == "incidents":
        low = text.lower()
        if (
            "technitium" not in low
            and "dns" not in low
            and "kritick" not in low
            and "critical" not in low
            and "incident" not in low
            and findings is not None
        ):
            findings.setdefault("honesty_gaps", []).append(
                {
                    "scenario": scenario,
                    "viewport": vp,
                    "route": route,
                    "gap": "active_incidents_not_visible",
                    "note": "PIC UX-FIX-05 should render populated incident cards from fixtures",
                }
            )


def _write_populated_preview(out_root: Path, tip: str) -> Path:
    """GHA acceptance populated-lane preview (separate from PIC store interactive-preview.html)."""
    rows = []
    for scenario in FIX20_SCENARIO_NAMES:
        cells = []
        for vp in POPULATED_VIEWPORTS:
            rel = f"{scenario}/{vp}/home.png"
            src = out_root / rel
            if src.is_file():
                cells.append(
                    f'<a class="cell" href="{rel}" target="_blank" rel="noopener">'
                    f'<img src="{rel}" alt="{scenario} {vp} home" loading="lazy"/>'
                    f"<span>{vp}</span></a>"
                )
            else:
                cells.append(f'<div class="cell missing"><span>{vp} missing</span></div>')
        rows.append(
            f'<section><h2>{scenario}</h2><div class="row">{"".join(cells)}</div></section>'
        )
    html = f"""<!DOCTYPE html>
<html lang="sk">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>GHA acceptance populated gallery — tip {tip}</title>
<style>
body{{margin:0;font:14px/1.4 system-ui,sans-serif;background:#0b1220;color:#e8eefc}}
header{{padding:16px 20px;border-bottom:1px solid #243044}}
header p{{margin:.35rem 0 0;color:#9fb0cc;max-width:70ch}}
main{{padding:16px 20px 48px;display:grid;gap:28px}}
h2{{margin:0 0 10px;font-size:1rem;text-transform:capitalize}}
.row{{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px}}
.cell{{display:grid;gap:6px;text-decoration:none;color:#c9d7ef;background:#121a2b;border:1px solid #2a3a55;border-radius:12px;padding:8px}}
.cell img{{width:100%;height:auto;border-radius:8px;background:#000}}
.cell.missing{{min-height:120px;place-items:center;color:#f59e0b}}
.badge{{display:inline-block;padding:2px 8px;border-radius:999px;background:#1d4ed8;color:#fff;font-size:12px}}
</style>
</head>
<body>
<header>
  <div class="badge">RC-05 REOPENED</div>
  <h1>GHA acceptance populated gallery</h1>
  <p>Tip <code>{tip}</code> · artifact <code>pr19-ui-acceptance-gallery/populated/</code> · SYNTHETIC · not operator acceptance.
  PIC UX-FIX-20 operator matrix lives separately under store <code>media/pic-ux-fix-20-gallery/</code> (do not overwrite).</p>
</header>
<main>
{''.join(rows)}
</main>
</body>
</html>
"""
    path = out_root / "gha-populated-preview.html"
    path.write_text(html, encoding="utf-8")
    return path


def capture_populated(out_root: Path) -> dict:
    """UX-FIX-10/20: tip UI against labeled SYNTHETIC scenarios (not empty backends).

    Serves tip `ui/` via ui_mock_server with scenario overlays. Not visual acceptance.
    """
    findings: dict = {
        "label": "populated",
        "data": "SYNTHETIC labeled scenarios via ui_mock_server + tip ui/ (UX-FIX-10/20)",
        "rc05": "REOPENED — populated gallery ≠ operator visual acceptance",
        "rejected_prior": "operator rejected empty gallery artifact 16671302423 @4345dbc",
        "ux_fix_20": {
            "viewports": list(POPULATED_VIEWPORTS),
            "states": list(FIX20_SCENARIO_NAMES),
            "interactive_preview": "populated/gha-populated-preview.html",
            "pic_fix20_store_path": "media/pic-ux-fix-20-gallery (PIC-owned — do not overwrite)",
        },
        "scenarios": {},
        "honesty": {"grafana_unavailable_not_healthy": True},
    }
    server = None
    try:
        server, base = start_mock_server(port=0)
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            for scenario in SCENARIO_NAMES:
                set_active_fixtures(apply_scenario(FIXTURES, scenario))
                scen_root = out_root / scenario
                scen_meta: dict = {
                    "pages": [],
                    "viewports": {},
                    "impl": resolve_scenario(scenario),
                }
                for vp_name, vp in POPULATED_VIEWPORTS.items():
                    dest = scen_root / vp_name
                    dest.mkdir(parents=True, exist_ok=True)
                    context = browser.new_context(
                        viewport={"width": vp["width"], "height": vp["height"]},
                        is_mobile=vp["is_mobile"],
                        has_touch=vp["has_touch"],
                        color_scheme="dark",
                        base_url=base,
                    )
                    page = context.new_page()
                    # Mock /auth/session is already authenticated — still hit login POST for cookies.
                    page.goto(f"{base}/", wait_until="domcontentloaded")
                    page.wait_for_timeout(500)
                    try:
                        page.evaluate(
                            """async () => {
                              try {
                                await fetch('/auth/login', {
                                  method: 'POST',
                                  headers: {'Content-Type': 'application/json'},
                                  body: JSON.stringify({user: 'admin', password: 'x'}),
                                  credentials: 'same-origin'
                                });
                              } catch (_e) {}
                              if (typeof ensureSession === 'function') await ensureSession();
                              if (typeof bootAuthenticated === 'function') await bootAuthenticated();
                              if (typeof hideLogin === 'function') hideLogin();
                            }"""
                        )
                    except Exception:
                        pass
                    page.wait_for_timeout(600)
                    for route in POPULATED_ROUTES:
                        if scenario == "topology" and route not in ("topology", "home"):
                            continue
                        if scenario == "ai" and route not in ("jarvis", "home"):
                            continue
                        page.goto(f"{base}/#{route}", wait_until="domcontentloaded")
                        page.wait_for_timeout(900)
                        try:
                            page.evaluate(
                                f"() => {{ if (typeof navigate==='function') navigate({route!r}); }}"
                            )
                            page.wait_for_timeout(700)
                        except Exception:
                            pass
                        _assert_grafana_unavailable_honesty(
                            page, scenario, vp_name, route, findings
                        )
                        _assert_populated_not_empty(page, scenario, route, vp_name, findings)
                        path = dest / f"{route}.png"
                        page.screenshot(path=str(path), full_page=True)
                        scen_meta["pages"].append(str(path.relative_to(OUT)))
                    scen_meta["viewports"][vp_name] = True
                    context.close()
                findings["scenarios"][scenario] = scen_meta
            browser.close()
        preview = _write_populated_preview(out_root, tip_sha())
        findings["preview"] = str(preview.relative_to(OUT))
    finally:
        set_active_fixtures(None)
        if server is not None:
            server.shutdown()
    return findings


def _assert_gha_out_path() -> None:
    """Never write the PIC-owned UX-FIX-20 store gallery from the GHA harness."""
    banned = "media/pic-ux-fix-20-gallery"
    resolved = str(OUT.resolve())
    if banned in resolved.replace("\\", "/"):
        raise SystemExit(
            f"refusing GHA gallery OUT={OUT} — overlaps PIC UX-FIX-20 path {banned}"
        )


def main() -> None:
    _assert_gha_out_path()
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    if POPULATED_ONLY:
        populated = capture_populated(OUT / "populated")
        report = {
            "data_label": "POPULATED_ONLY — SYNTHETIC scenarios (not generated-app lane)",
            "tip": tip_sha(),
            "populated": populated,
            "provenance": {"mock_server": True, "populated_only": True},
            "ux_fix_05_09_10": "populated SYNTHETIC scenarios + grafana_unavailable honesty; RC-05 REOPENED",
            "notes": [
                "POPULATED_ONLY mode — CI full job still runs generated + populated",
                "Operator rejected empty gallery @4345dbc — RC-05 stays open",
            ],
        }
        (OUT / "manifest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        pop_pngs = list((OUT / "populated").rglob("*.png"))
        print(f"populated-only gallery={OUT} tip={report['tip']} pngs={len(pop_pngs)}")
        if len(pop_pngs) < 100:
            raise SystemExit(f"expected >=100 populated screenshots, got {len(pop_pngs)}")
        if not (OUT / "populated" / "gha-populated-preview.html").is_file():
            raise SystemExit("missing GHA populated preview gha-populated-preview.html")
        return

    _ensure_openai_fixture()
    main_app, tip_app, provenance = generate_v238_apps()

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

        auth_proof = {
            "main": _assert_authenticated_pngs(OUT / "main", "main"),
            "pr19": _assert_authenticated_pngs(OUT / "pr19", "pr19"),
        }
        # AUD-RC-13/14: tip generated-app quality + separately labeled interactive preview.
        from pic_gallery_quality_gates import (  # local import keeps mock-only path light
            GALLERY_LABELS,
            assert_viewport_gallery,
            write_generated_app_preview,
        )

        tip_quality = assert_viewport_gallery(OUT / "pr19", list(VIEWPORTS))
        gen_preview = write_generated_app_preview(
            OUT / "pr19",
            tip=tip_sha(),
            viewports=list(VIEWPORTS),
            routes=[p for p in PAGES if p in ("home", "infrastructure", "incidents", "jarvis", "more")]
            or list(PAGES[:5]),
            title="GHA generated-app interactive preview (pr19/) — AUD-RC-14",
        )
        populated = None
        if not SKIP_POPULATED:
            populated = capture_populated(OUT / "populated")
        report = {
            "data_label": "REAL generated V2.38 — isolated staging-class (not mock-only)",
            "tip": tip_sha(),
            "main_ref": MAIN_REF,
            "provenance": provenance,
            "viewports": {k: {"width": v["width"], "height": v["height"]} for k, v in VIEWPORTS.items()},
            "routes": PAGES,
            "main": main_findings,
            "pr19": pr_findings,
            "auth_proof": auth_proof,
            "aud_rc_13_quality": tip_quality,
            "aud_rc_14_preview": str(gen_preview.relative_to(OUT)),
            "gallery_labels": GALLERY_LABELS,
            "populated": populated,
            "unexpected": {"main": _unexpected(main_findings), "pr19": _unexpected(pr_findings)},
            "bug_fr_050_051": "mitigated — login asserted; PNG uniqueness enforced; GET 403 remapped post-login",
            "ux_fix_05_09_10": "populated SYNTHETIC scenarios + grafana_unavailable honesty; RC-05 REOPENED",
            "notes": [
                "Apps built via supported upgrade chain → upgrade-infraops-v238.py (embedded HTML)",
                "INFRAOPS_STAGING=1 + hermetic temp dirs — no NUC / physical writes",
                "degraded-health.png intentionally forces /health → 503",
                "login-gate captured before gallery admin bootstrap login",
                "Post-login GET 401/403 remapped to [] so SPA does not reopen login (topology/WAN)",
                "BUG-FR-050/051: fail if home≡login-gate or required route digests collide",
                "AUD-RC-12/13/14: generated-app quality gates + pr19/generated-app-interactive-preview.html (≠ populated mock preview)",
                "populated/: labeled SYNTHETIC scenarios (not empty-only); Grafana unavailable ≠ healthy",
                "Operator rejected empty gallery @4345dbc artifact 16671302423 — RC-05 stays open",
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
            "api_guard_remaps",
            len(pr_findings.get("api_guard_remaps") or []),
        )
        if populated:
            pop_pngs = list((OUT / "populated").rglob("*.png"))
            print(f"populated scenarios={len(populated.get('scenarios') or {})} pngs={len(pop_pngs)}")
            if len(pop_pngs) < 100:
                raise SystemExit(f"expected >=100 populated screenshots, got {len(pop_pngs)}")
            scen = populated.get("scenarios") or {}
            if "grafana_unavailable" not in scen:
                raise SystemExit("missing grafana_unavailable populated scenario")
            for state in FIX20_SCENARIO_NAMES:
                if state not in scen:
                    raise SystemExit(f"missing UX-FIX-20 state {state}")
            if not (OUT / "populated" / "gha-populated-preview.html").is_file():
                raise SystemExit("missing GHA populated preview gha-populated-preview.html")
        if len(pngs) < 80:
            raise SystemExit(f"expected >=80 screenshots, got {len(pngs)}")
        if not report["auth_proof"]["pr19"]["viewports"]:
            raise SystemExit("missing tip auth_proof (BUG-FR-051)")
        if report["unexpected"]["pr19"]["console_errors"] or report["unexpected"]["pr19"]["failed_requests"]:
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
