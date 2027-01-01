#!/usr/bin/env python3
"""Assemble ui/index.html from extracted core + UX overhaul modules."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "ui"
MODULES = UI / "modules"
MARKER_CSS = "/* __UX_OVERHAUL_CSS__ */"
MARKER_JS = "/* __UX_OVERHAUL_JS__ */"
MARKER_CSS_END = "/* __UX_OVERHAUL_CSS_END__ */"
MARKER_JS_END = "/* __UX_OVERHAUL_JS_END__ */"
MARKER_SEARCH = "/* __UX_SEARCH_REBIND__ */"
MARKER_SEARCH_END = "/* __UX_SEARCH_REBIND_END__ */"


def _strip_block(base: str, start: str, end: str) -> str:
    """Remove a marked injection block without leaving blank-line drift."""
    if start not in base:
        return base
    pre, rest = base.split(start, 1)
    _, post = rest.split(end, 1)
    return pre.rstrip("\n") + "\n" + post.lstrip("\n")


def build() -> Path:
    base = (UI / "index.html").read_text(encoding="utf-8")
    css = (MODULES / "ux-overhaul.css").read_text(encoding="utf-8").strip("\n")
    workspace_css = MODULES / "operations-workspace.css"
    if workspace_css.is_file():
        css = css + "\n" + workspace_css.read_text(encoding="utf-8").strip("\n")
    integration_css = MODULES / "integration-management.css"
    if integration_css.is_file():
        css = css + "\n" + integration_css.read_text(encoding="utf-8").strip("\n")
    map_js = (MODULES / "infrastructure-map.js").read_text(encoding="utf-8").strip("\n")
    js = map_js + "\n" + (MODULES / "ux-overhaul.js").read_text(encoding="utf-8").strip("\n")
    workspace_js = MODULES / "operations-workspace.js"
    if workspace_js.is_file():
        js = js + "\n" + workspace_js.read_text(encoding="utf-8").strip("\n")
    integration_js = MODULES / "integration-management.js"
    if integration_js.is_file():
        js = js + "\n" + integration_js.read_text(encoding="utf-8").strip("\n")

    # Strip previous overhaul injections if re-run (must stay idempotent — R2).
    base = _strip_block(base, MARKER_CSS, MARKER_CSS_END)
    base = _strip_block(base, MARKER_JS, MARKER_JS_END)
    base = _strip_block(base, MARKER_SEARCH, MARKER_SEARCH_END)

    if "</style>" not in base or "</script>" not in base:
        raise SystemExit("ui/index.html missing style/script anchors")

    css_block = f"\n{MARKER_CSS}\n{css}\n{MARKER_CSS_END}\n"
    js_block = f"\n{MARKER_JS}\n{js}\n{MARKER_JS_END}\n"

    base = base.replace("</style>", css_block + "</style>", 1)
    # Replace legacy 5-tab boot with overhaul (keeps later wireChrome/navigate boot).
    legacy = (
        "const PRIMARY_NAV=[['home','Home'],['infrastructure','Infrastructure'],"
        "['jarvis','Jarvis'],['incidents','Incidents'],['more','More']];"
        "const nav=document.getElementById('navigation');nav.replaceChildren();"
        "for(const [id,title] of PRIMARY_NAV){const b=button(title,()=>navigate(id),'nav-button');"
        "b.dataset.page=id;nav.append(b);}const bottom=document.getElementById('bottom-nav');"
        "if(bottom){bottom.replaceChildren();for(const [id,title] of PRIMARY_NAV){"
        "const b=button(title,()=>navigate(id),'tab-button');b.dataset.page=id;"
        "const badge=el('span','','nav-badge');badge.id='badge-'+id;badge.hidden=true;"
        "b.append(badge);bottom.append(b);}}"
    )
    if "const PRIMARY_NAV=SIDEBAR_NAV;" in base and legacy not in base:
        # Previous build left a stub — restore legacy so re-injection is idempotent.
        base = base.replace("const PRIMARY_NAV=SIDEBAR_NAV;", legacy, 1)
    if legacy not in base:
        raise SystemExit("ui/index.html missing legacy PRIMARY_NAV boot block")
    base = base.replace(legacy, js_block + "const PRIMARY_NAV=SIDEBAR_NAV;", 1)

    # Rebind global search AFTER legacy boot. Must always run: legacy attaches a
    # page-only search listener that overwrites device results (Playwright test_09).
    # cloneNode drops prior listeners (enhanceSearch + legacy) — single final owner.
    rebind = (
        f"\n{MARKER_SEARCH}\n"
        "(function(){\n"
        " const prev=document.getElementById('global-search');\n"
        " const results=document.getElementById('search-results');\n"
        " if(!prev||!results||typeof renderSearchResults!=='function')return;\n"
        " const search=prev.cloneNode(true);\n"
        " prev.parentNode.replaceChild(search,prev);\n"
        " search.id='global-search';\n"
        " search.placeholder='Search devices, incidents, settings…  ⌘K';\n"
        " search.addEventListener('input',()=>renderSearchResults(search.value,results,()=>{search.value='';}));\n"
        " window.__jarvisChromeEnhanced=true;\n"
        " const stop=document.getElementById('stop-button');\n"
        " if(stop){\n"
        "  const next=stop.cloneNode(true);stop.parentNode.replaceChild(next,stop);next.id='stop-button';next.dataset.boundStop='1';\n"
        "  next.addEventListener('click',()=>navigate('automations'));\n"
        " }\n"
        "})();\n"
        f"{MARKER_SEARCH_END}\n"
    )
    base = base.replace("</script>", rebind + "</script>", 1)

    # Keep hybrid AI mode strings discoverable for contract tests even if core changes.
    required = (
        "local_first",
        "local_only",
        "cloud_first",
        "cloud_only",
        "hybrid",
        "offline",
        "Autonomous",
        "Automatic",
        "Monitoring Only",
    )
    missing = [item for item in required if item not in base]
    if missing:
        raise SystemExit(f"built UI missing required strings: {missing}")

    (UI / "index.html").write_text(base, encoding="utf-8")
    return UI / "index.html"


if __name__ == "__main__":
    path = build()
    print(f"built {path} ({path.stat().st_size} bytes)")
