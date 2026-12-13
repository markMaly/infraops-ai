#!/usr/bin/env python3
"""UX-FIX-20: capture PIC shell gallery matrix + write interactive preview.

Viewports: iPhone, iPad portrait, iPad landscape, 1440, 1920.
States: healthy / degraded / critical / recovering / verified.

SYNTHETIC mock fixtures only — RC-05 stays REOPENED (not operator acceptance).
Coordinate with gallery sibling bc-eadd5282: this lane owns tip pic-shell evidence.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from playwright.sync_api import sync_playwright  # noqa: E402

from ui_gallery_scenarios import (  # noqa: E402
    FIX20_ROUTES,
    FIX20_SCENARIO_NAMES,
    FIX20_VIEWPORTS,
    apply_scenario,
)
from ui_mock_server import FIXTURES, set_active_fixtures, start_mock_server  # noqa: E402

DEFAULT_OUT = Path(
    "/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media/pic-ux-fix-20-gallery"
)
OUT = Path(os.environ.get("INFRAOPS_FIX20_GALLERY", str(DEFAULT_OUT)))
CHROME = os.environ.get("INFRAOPS_CHROME", "/usr/local/bin/google-chrome")
GALLERY_SIBLING = "bc-eadd5282-a400-5b09-b992-bb1c68a24970"


def _launch(p):
    kwargs = {"headless": True, "args": ["--no-sandbox", "--disable-dev-shm-usage"]}
    if CHROME and Path(CHROME).exists():
        kwargs["executable_path"] = CHROME
    return p.chromium.launch(**kwargs)


def _boot(page, base: str) -> None:
    page.goto(f"{base}/", wait_until="domcontentloaded")
    page.wait_for_timeout(400)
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
    page.wait_for_timeout(500)


def _write_preview(out: Path, files: list[dict], tip: str) -> Path:
    preview = out / "interactive-preview.html"
    cards = []
    for row in files:
        rel = row["file"]
        cards.append(
            f"""<figure data-scenario="{row['scenario']}" data-vp="{row['viewport']}" data-route="{row['route']}">
  <img src="{rel}" alt="{row['scenario']} {row['viewport']} {row['route']}" loading="lazy"/>
  <figcaption><strong>{row['scenario']}</strong> · {row['viewport']} · {row['route']}</figcaption>
</figure>"""
        )
    scenarios = "".join(f'<option value="{s}">{s}</option>' for s in FIX20_SCENARIO_NAMES)
    vps = "".join(f'<option value="{v}">{v}</option>' for v in FIX20_VIEWPORTS)
    routes = "".join(f'<option value="{r}">{r}</option>' for r in FIX20_ROUTES)
    html = f"""<!doctype html>
<html lang="sk">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>PIC UX-FIX-20 gallery preview (RC-05 REOPENED)</title>
<style>
:root {{ color-scheme: dark; --bg:#0b0e14; --card:#161c28; --line:#243044; --text:#eef2f8; --muted:#8b97ab; --accent:#3b82f6; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; font-family: "Source Sans 3", ui-sans-serif, system-ui, sans-serif; background:radial-gradient(900px 420px at 50% -10%,rgba(59,130,246,.12),transparent 55%),var(--bg); color:var(--text); }}
header {{ padding:20px 24px 8px; max-width:1400px; margin:0 auto; }}
header h1 {{ margin:0 0 6px; font-size:1.35rem; letter-spacing:-.02em; }}
header p {{ margin:0; color:var(--muted); font-size:.9rem; }}
.banner {{ margin:12px 0 0; padding:10px 12px; border-radius:10px; border:1px solid #3a2a12; background:#1a160f; color:#fbbf24; font-size:.82rem; }}
.controls {{ display:flex; flex-wrap:wrap; gap:10px; padding:12px 24px 8px; max-width:1400px; margin:0 auto; position:sticky; top:0; background:color-mix(in oklab,var(--bg) 92%,transparent); backdrop-filter:blur(8px); z-index:5; }}
select {{ background:var(--card); color:var(--text); border:1px solid var(--line); border-radius:10px; padding:8px 10px; min-height:40px; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(280px,1fr)); gap:14px; padding:12px 24px 40px; max-width:1400px; margin:0 auto; }}
figure {{ margin:0; background:var(--card); border:1px solid var(--line); border-radius:14px; overflow:hidden; display:grid; }}
figure[hidden] {{ display:none; }}
img {{ width:100%; height:auto; display:block; background:#000; }}
figcaption {{ padding:10px 12px; font-size:.78rem; color:var(--muted); }}
figcaption strong {{ color:var(--text); }}
.count {{ margin-left:auto; align-self:center; color:var(--muted); font-size:.85rem; }}
</style>
</head>
<body>
<header>
  <h1>PIC UX-FIX-20 interactive preview</h1>
  <p>Tip <code>{tip}</code> · SYNTHETIC mock · sibling gallery agent <code>{GALLERY_SIBLING}</code></p>
  <div class="banner">RC-05 REOPENED — evidence only, not operator visual acceptance. Compare to media/ux-direction mocks.</div>
</header>
<div class="controls">
  <label>State <select id="scenario"><option value="">all</option>{scenarios}</select></label>
  <label>Viewport <select id="vp"><option value="">all</option>{vps}</select></label>
  <label>Route <select id="route"><option value="">all</option>{routes}</select></label>
  <span class="count" id="count"></span>
</div>
<main class="grid" id="grid">
{chr(10).join(cards)}
</main>
<script>
const grid=document.getElementById('grid');
const els=[...grid.querySelectorAll('figure')];
function apply(){{
  const s=document.getElementById('scenario').value;
  const v=document.getElementById('vp').value;
  const r=document.getElementById('route').value;
  let n=0;
  for(const el of els){{
    const ok=(!s||el.dataset.scenario===s)&&(!v||el.dataset.vp===v)&&(!r||el.dataset.route===r);
    el.hidden=!ok; if(ok)n++;
  }}
  document.getElementById('count').textContent=n+' shots';
}}
for(const id of ['scenario','vp','route'])document.getElementById(id).addEventListener('change',apply);
apply();
</script>
</body>
</html>
"""
    preview.write_text(html, encoding="utf-8")
    return preview


def main() -> None:
    tip = ""
    try:
        tip = (
            __import__("subprocess")
            .check_output(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"], text=True)
            .strip()
        )
    except Exception:
        tip = "unknown"

    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    files: list[dict] = []
    server = None
    try:
        server, base = start_mock_server(port=0)
        with sync_playwright() as p:
            browser = _launch(p)
            for scenario in FIX20_SCENARIO_NAMES:
                set_active_fixtures(apply_scenario(FIXTURES, scenario))
                for vp_name, vp in FIX20_VIEWPORTS.items():
                    dest = OUT / scenario / vp_name
                    dest.mkdir(parents=True, exist_ok=True)
                    context = browser.new_context(
                        viewport={"width": vp["width"], "height": vp["height"]},
                        is_mobile=vp["is_mobile"],
                        has_touch=vp["has_touch"],
                        color_scheme="dark",
                        base_url=base,
                    )
                    page = context.new_page()
                    _boot(page, base)
                    pic = page.evaluate("() => document.body.classList.contains('pic-shell')")
                    for route in FIX20_ROUTES:
                        page.goto(f"{base}/#{route}", wait_until="domcontentloaded")
                        page.wait_for_timeout(700)
                        try:
                            page.evaluate(
                                f"() => {{ if (typeof navigate==='function') navigate({route!r}); }}"
                            )
                            page.wait_for_timeout(800)
                        except Exception:
                            pass
                        rel = f"{scenario}/{vp_name}/{route}.png"
                        path = OUT / rel
                        page.screenshot(path=str(path), full_page=True)
                        files.append(
                            {
                                "scenario": scenario,
                                "viewport": vp_name,
                                "route": route,
                                "file": rel,
                                "pic_shell": bool(pic),
                                "bytes": path.stat().st_size,
                            }
                        )
                    context.close()
            browser.close()
    finally:
        set_active_fixtures(None)
        if server is not None:
            server.shutdown()

    preview = _write_preview(OUT, files, tip)
    manifest = {
        "fix": "UX-FIX-20",
        "simulated": True,
        "rc05": "REOPENED",
        "evidence_only_not_acceptance": True,
        "tip_sha": tip,
        "pr": 19,
        "gallery_sibling": GALLERY_SIBLING,
        "coordination": "PIC owns tip pic-shell FIX-20 matrix; sibling bc-eadd5282 owns broader UI/UX acceptance gallery — do not fight paths",
        "viewports": FIX20_VIEWPORTS,
        "scenarios": list(FIX20_SCENARIO_NAMES),
        "routes": list(FIX20_ROUTES),
        "files": files,
        "preview": "interactive-preview.html",
        "captured_at_unix": int(time.time()),
        "png_count": len(files),
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"FIX-20 gallery={OUT} tip={tip} pngs={len(files)} preview={preview}")
    if len(files) < 80:
        raise SystemExit(f"expected >=80 screenshots (5×5×4), got {len(files)}")


if __name__ == "__main__":
    main()
