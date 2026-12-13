#!/usr/bin/env python3
"""AUD-RC-13 screenshot quality gates for PIC generated-app acceptance.

Fail closed on login-collapse, tiny blanks, and missing PIC direction markers.
RC-05 stays REOPENED — gates prove evidence quality, not operator acceptance.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

# Minimum PNG size — login/blank collapse is typically smaller or identical across routes.
MIN_PNG_BYTES = 8_000

# Required authenticated route set for AUD-RC-12/13.
REQUIRED_ROUTES = (
    "home",
    "infrastructure",
    "incidents",
    "jarvis",
    "more",
)

# Direction markers expected in generated tip UI (PIC shell).
PIC_DIRECTION_MARKERS = (
    "pic-shell",
    "Personal Intelligence Center",
    "Domov",
)

GALLERY_LABELS = {
    "generated_app": "GENERATED-APP (upgrade-chain V2.38 — not mock-only)",
    "synthetic_mock": "SYNTHETIC mock (ui_mock_server — FIX-20 matrix)",
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def assert_png_quality(path: Path, *, min_bytes: int = MIN_PNG_BYTES) -> dict[str, Any]:
    if not path.is_file():
        raise AssertionError(f"missing screenshot: {path}")
    size = path.stat().st_size
    if size < min_bytes:
        raise AssertionError(f"AUD-RC-13: {path} too small ({size} < {min_bytes}) — blank/collapse?")
    head = path.read_bytes()[:8]
    if head[:4] != b"\x89PNG":
        raise AssertionError(f"AUD-RC-13: {path} is not a PNG")
    return {"path": str(path), "bytes": size, "sha256": sha256_file(path)}


def assert_not_login_collapse(dest: Path, routes: tuple[str, ...] = REQUIRED_ROUTES) -> dict[str, Any]:
    """AUD-RC-13: authenticated shots must not equal login-gate; routes must diverge."""
    login = dest / "login-gate.png"
    if not login.is_file():
        raise AssertionError(f"AUD-RC-13: missing login-gate.png under {dest}")
    login_digest = sha256_file(login)
    digests: dict[str, str] = {}
    sizes: dict[str, int] = {}
    for name in routes:
        path = dest / f"{name}.png"
        meta = assert_png_quality(path)
        digests[name] = meta["sha256"]
        sizes[name] = meta["bytes"]
        if digests[name] == login_digest:
            raise AssertionError(
                f"AUD-RC-13/BUG-FR-050: {path.name} identical to login-gate.png under {dest}"
            )
    unique = set(digests.values())
    if len(unique) < min(3, len(routes)):
        raise AssertionError(
            f"AUD-RC-13: route collapse under {dest} — only {len(unique)} unique digests for {routes}"
        )
    return {
        "login_sha256": login_digest,
        "route_sha256": digests,
        "route_bytes": sizes,
        "unique_digests": len(unique),
    }


def assert_pic_shell_markers(page_eval: dict[str, Any], where: str) -> None:
    """AUD-RC-12: live page must be pic-shell with PIC direction strings."""
    if not page_eval.get("pic_shell"):
        raise AssertionError(f"AUD-RC-12: {where}: body missing pic-shell class")
    hay = f"{page_eval.get('body_text') or ''}\n{page_eval.get('nav_text') or ''}"
    for marker in ("Personal Intelligence Center", "Domov"):
        if marker not in hay:
            raise AssertionError(f"AUD-RC-12: {where}: missing PIC marker {marker!r}")


def evaluate_pic_shell(page) -> dict[str, Any]:
    """Collect PIC shell markers from a Playwright page."""
    return page.evaluate(
        """() => {
          const body = document.body;
          const nav = document.getElementById('navigation') || document.getElementById('bottom-nav');
          return {
            pic_shell: !!(body && body.classList.contains('pic-shell')),
            body_text: (body && body.innerText || '').slice(0, 4000),
            nav_text: (nav && nav.innerText || ''),
            login_visible: !!(document.getElementById('login-gate') &&
              document.getElementById('login-gate').offsetParent !== null),
          };
        }"""
    )


def assert_viewport_gallery(out_root: Path, viewports: tuple[str, ...] | list[str]) -> dict[str, Any]:
    """Run AUD-RC-13 gates across all viewports under a generated-app gallery root."""
    proof: dict[str, Any] = {"viewports": {}, "label": GALLERY_LABELS["generated_app"]}
    for vp in viewports:
        dest = out_root / vp
        if not dest.is_dir():
            raise AssertionError(f"AUD-RC-13: missing viewport dir {dest}")
        proof["viewports"][vp] = assert_not_login_collapse(dest)
    return proof


def write_generated_app_preview(
    out_root: Path,
    *,
    tip: str,
    viewports: list[str],
    routes: list[str],
    title: str = "PIC AUD-RC-14 generated-app interactive preview",
) -> Path:
    """AUD-RC-14: interactive preview clearly labeled as generated-app (not mock gallery)."""
    cards = []
    for vp in viewports:
        for route in ["login-gate", *routes]:
            rel = f"{vp}/{route}.png"
            src = out_root / rel
            if not src.is_file():
                continue
            cards.append(
                f"""<figure data-vp="{vp}" data-route="{route}">
  <img src="{rel}" alt="{vp} {route}" loading="lazy"/>
  <figcaption><strong>{vp}</strong> · {route}</figcaption>
</figure>"""
            )
    vp_opts = "".join(f'<option value="{v}">{v}</option>' for v in viewports)
    route_opts = "".join(
        f'<option value="{r}">{r}</option>' for r in ["login-gate", *routes]
    )
    html = f"""<!doctype html>
<html lang="sk">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{title}</title>
<style>
:root {{ color-scheme: dark; --bg:#0b0e14; --card:#161c28; --line:#243044; --text:#eef2f8; --muted:#8b97ab; --warn:#f59e0b; --ok:#22c55e; }}
body {{ margin:0; font-family:"Source Sans 3",ui-sans-serif,system-ui,sans-serif; background:var(--bg); color:var(--text); }}
header {{ padding:20px 24px; max-width:1400px; margin:0 auto; }}
.badge {{ display:inline-block; padding:4px 10px; border-radius:999px; font-size:.75rem; font-weight:700; margin-right:8px; }}
.badge.gen {{ background:#1d4ed8; color:#fff; }}
.badge.mock {{ background:#334155; color:#cbd5e1; }}
.banner {{ margin-top:12px; padding:10px 12px; border:1px solid #4a3b1d; background:#1a160f; color:var(--warn); border-radius:10px; font-size:.85rem; }}
.controls {{ display:flex; flex-wrap:wrap; gap:10px; padding:8px 24px; max-width:1400px; margin:0 auto; position:sticky; top:0; background:color-mix(in oklab,var(--bg) 92%,transparent); z-index:5; }}
select {{ background:var(--card); color:var(--text); border:1px solid var(--line); border-radius:10px; padding:8px 10px; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(260px,1fr)); gap:14px; padding:12px 24px 48px; max-width:1400px; margin:0 auto; }}
figure {{ margin:0; background:var(--card); border:1px solid var(--line); border-radius:14px; overflow:hidden; }}
figure[hidden] {{ display:none; }}
img {{ width:100%; display:block; background:#000; }}
figcaption {{ padding:10px 12px; font-size:.78rem; color:var(--muted); }}
.count {{ margin-left:auto; color:var(--muted); align-self:center; }}
.sep {{ max-width:1400px; margin:0 auto; padding:0 24px 8px; color:var(--muted); font-size:.8rem; }}
</style>
</head>
<body>
<header>
  <span class="badge gen">{GALLERY_LABELS['generated_app']}</span>
  <span class="badge mock">≠ {GALLERY_LABELS['synthetic_mock']}</span>
  <h1>{title}</h1>
  <p>Tip <code>{tip}</code> · AUD-RC-12/13/14 · upgrade-chain embed of tip <code>ui/</code></p>
  <div class="banner">RC-05 REOPENED — generated-app evidence only. Not operator visual acceptance. Mock FIX-20 gallery stays at media/pic-ux-fix-20-gallery/.</div>
</header>
<p class="sep">Filter live screenshots from the generated V2.38 app (authenticated chrome + login-gate baseline).</p>
<div class="controls">
  <label>Viewport <select id="vp"><option value="">all</option>{vp_opts}</select></label>
  <label>Route <select id="route"><option value="">all</option>{route_opts}</select></label>
  <span class="count" id="count"></span>
</div>
<main class="grid" id="grid">
{chr(10).join(cards)}
</main>
<script>
const els=[...document.querySelectorAll('#grid figure')];
function apply(){{
  const v=document.getElementById('vp').value;
  const r=document.getElementById('route').value;
  let n=0;
  for(const el of els){{
    const ok=(!v||el.dataset.vp===v)&&(!r||el.dataset.route===r);
    el.hidden=!ok; if(ok)n++;
  }}
  document.getElementById('count').textContent=n+' shots';
}}
document.getElementById('vp').onchange=apply;
document.getElementById('route').onchange=apply;
apply();
</script>
</body>
</html>
"""
    path = out_root / "generated-app-interactive-preview.html"
    path.write_text(html, encoding="utf-8")
    return path
