#!/usr/bin/env python3
"""Assemble ui/index.html from extracted core + UX overhaul modules."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "ui"
MODULES = UI / "modules"
MARKER_CSS = "/* __UX_OVERHAUL_CSS__ */"
MARKER_JS = "/* __UX_OVERHAUL_JS__ */"


def build() -> Path:
    base = (UI / "index.html").read_text(encoding="utf-8")
    css = (MODULES / "ux-overhaul.css").read_text(encoding="utf-8")
    js = (MODULES / "ux-overhaul.js").read_text(encoding="utf-8")

    # Strip previous overhaul injections if re-run.
    if MARKER_CSS in base:
        pre, rest = base.split(MARKER_CSS, 1)
        _, post = rest.split("/* __UX_OVERHAUL_CSS_END__ */", 1)
        base = pre + post
    if MARKER_JS in base:
        pre, rest = base.split(MARKER_JS, 1)
        _, post = rest.split("/* __UX_OVERHAUL_JS_END__ */", 1)
        base = pre + post

    if "</style>" not in base or "</script>" not in base:
        raise SystemExit("ui/index.html missing style/script anchors")

    css_block = f"\n{MARKER_CSS}\n{css}\n/* __UX_OVERHAUL_CSS_END__ */\n"
    js_block = f"\n{MARKER_JS}\n{js}\n/* __UX_OVERHAUL_JS_END__ */\n"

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

    # Rebind global search after legacy boot attaches page-only handlers.
    if "/* __UX_SEARCH_REBIND__ */" in base:
        pre, rest = base.split("/* __UX_SEARCH_REBIND__ */", 1)
        _, post = rest.split("/* __UX_SEARCH_REBIND_END__ */", 1)
        base = pre + post
    rebind = """
/* __UX_SEARCH_REBIND__ */
(function(){
 const prev=document.getElementById('global-search');
 const results=document.getElementById('search-results');
 if(!prev||!results||typeof renderSearchResults!=='function')return;
 const search=prev.cloneNode(true);
 prev.parentNode.replaceChild(search,prev);
 search.id='global-search';
 search.placeholder='Search devices, incidents, settings…  ⌘K';
 search.addEventListener('input',()=>renderSearchResults(search.value,results,()=>{search.value='';}));
 const stop=document.getElementById('stop-button');
 if(stop){
  const next=stop.cloneNode(true);stop.parentNode.replaceChild(next,stop);next.id='stop-button';
  next.addEventListener('click',()=>navigate('automations'));
 }
})();
/* __UX_SEARCH_REBIND_END__ */
"""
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
