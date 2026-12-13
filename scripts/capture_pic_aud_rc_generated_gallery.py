#!/usr/bin/env python3
"""AUD-RC-12/13/14: PIC generated-app browser acceptance gallery (not mock-only).

Boots tip V2.38 via upgrade-chain embed of ui/index.html — same class as GHA
ui-acceptance-gallery pr19/ lane — and writes PIC-owned store evidence:

  media/pic-aud-rc-generated-gallery/
    {viewport}/{route}.png
    generated-app-interactive-preview.html   # AUD-RC-14 (labeled ≠ FIX-20 mock)
    manifest.json

Quality gates (AUD-RC-13) fail closed on login collapse / blank PNGs / missing pic-shell.
RC-05 stays REOPENED. Does not overwrite media/pic-ux-fix-20-gallery/.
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

import capture_ui_acceptance_gallery as gha  # noqa: E402
from pic_gallery_quality_gates import (  # noqa: E402
    GALLERY_LABELS,
    REQUIRED_ROUTES,
    assert_pic_shell_markers,
    assert_viewport_gallery,
    evaluate_pic_shell,
    write_generated_app_preview,
)

DEFAULT_OUT = Path(
    "/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media/pic-aud-rc-generated-gallery"
)
OUT = Path(os.environ.get("INFRAOPS_PIC_AUD_RC_GALLERY", str(DEFAULT_OUT)))
CHROME = os.environ.get("INFRAOPS_CHROME", "/usr/local/bin/google-chrome")

# Match FIX-20 operator viewport set (names aligned with PIC store convention).
AUD_VIEWPORTS = {
    "iphone": {"width": 390, "height": 844, "is_mobile": True, "has_touch": True},
    "ipad-portrait": {"width": 768, "height": 1024, "is_mobile": True, "has_touch": True},
    "ipad-landscape": {"width": 1024, "height": 768, "is_mobile": True, "has_touch": True},
    "desktop1440": {"width": 1440, "height": 900, "is_mobile": False, "has_touch": False},
    "desktop1920": {"width": 1920, "height": 1080, "is_mobile": False, "has_touch": False},
}

AUD_ROUTES = list(REQUIRED_ROUTES)


def _launch(p):
    kwargs = {"headless": True, "args": ["--no-sandbox", "--disable-dev-shm-usage"]}
    if CHROME and Path(CHROME).exists():
        kwargs["executable_path"] = CHROME
    return p.chromium.launch(**kwargs)


def _assert_out_path() -> None:
    banned = "media/pic-ux-fix-20-gallery"
    if banned in str(OUT.resolve()).replace("\\", "/"):
        raise SystemExit(f"refusing OUT={OUT} — overlaps mock FIX-20 gallery {banned}")


def _generate_tip_only() -> tuple[str, dict]:
    """AUD-RC-12: tip generated app only (skip main baseline for PIC lane speed)."""
    print("generating tip V2.38…", flush=True)
    v237 = gha._chain_v237()
    tip_upgrade = gha._load_upgrade(REPO / "upgrades" / "upgrade-infraops-v238.py")
    tip_app = tip_upgrade.patch_agent(v237)
    if '"version":"2.38"' not in tip_app or "HTML =" not in tip_app:
        raise SystemExit("tip V2.38 generation failed markers")
    if "pic-shell" not in tip_app and "pic-shell" not in (REPO / "ui" / "index.html").read_text(
        encoding="utf-8"
    ):
        # Embedded HTML comes from tip ui via patch_agent — require pic-shell in tip sources.
        raise SystemExit("AUD-RC-12: tip UI missing pic-shell before generate")
    prov = {
        "kind": "generated_upgrade_chain_tip_only",
        "route": ("2.30…2.37", "2.38"),
        "mock_server": False,
        "isolated_staging_class": True,
        "label": GALLERY_LABELS["generated_app"],
    }
    return tip_app, prov


def capture_tip(base: str, out_root: Path) -> dict:
    findings: dict = {
        "label": "pic-aud-rc-generated",
        "data": GALLERY_LABELS["generated_app"],
        "pages": [],
        "pic_shell_checks": [],
        "api_guard_remaps": [],
    }
    with sync_playwright() as p:
        browser = _launch(p)
        for vp_name, vp in AUD_VIEWPORTS.items():
            dest = out_root / vp_name
            dest.mkdir(parents=True, exist_ok=True)
            context = browser.new_context(
                viewport={"width": vp["width"], "height": vp["height"]},
                is_mobile=vp["is_mobile"],
                has_touch=vp["has_touch"],
                color_scheme="dark",
                base_url=base,
            )
            page = context.new_page()

            page.goto(f"{base}/", wait_until="domcontentloaded")
            page.wait_for_timeout(600)
            page.screenshot(path=str(dest / "login-gate.png"), full_page=True)
            findings["pages"].append(f"{vp_name}/login-gate.png")

            gha._login(page, base)
            gha._boot_authenticated_shell(page, findings)
            gha._assert_no_login_gate(page, f"aud-rc/{vp_name}/post-login")

            shell = evaluate_pic_shell(page)
            assert_pic_shell_markers(shell, f"{vp_name}/post-login")
            findings["pic_shell_checks"].append({"viewport": vp_name, "ok": True})

            for route in AUD_ROUTES:
                gha._goto_route(page, base, route)
                gha._assert_no_login_gate(page, f"aud-rc/{vp_name}/{route}")
                markers = evaluate_pic_shell(page)
                if markers.get("login_visible"):
                    raise RuntimeError(f"AUD-RC-12: login visible on {vp_name}/{route}")
                assert_pic_shell_markers(markers, f"{vp_name}/{route}")
                path = dest / f"{route}.png"
                page.screenshot(path=str(path), full_page=True)
                findings["pages"].append(f"{vp_name}/{route}.png")

            context.close()
        browser.close()
    return findings


def main() -> None:
    _assert_out_path()
    gha._ensure_openai_fixture()
    tip = gha.tip_sha()

    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    tip_app, provenance = _generate_tip_only()
    proc = None
    try:
        proc, base, _work, _err = gha.start_generated_app(tip_app, 8090, "pic-aud-rc")
        findings = capture_tip(base, OUT)
        quality = assert_viewport_gallery(OUT, list(AUD_VIEWPORTS))
        preview = write_generated_app_preview(
            OUT,
            tip=tip,
            viewports=list(AUD_VIEWPORTS),
            routes=AUD_ROUTES,
        )
        report = {
            "aud_rc": ["AUD-RC-12", "AUD-RC-13", "AUD-RC-14"],
            "data_label": GALLERY_LABELS["generated_app"],
            "separate_from": {
                "mock_fix20": "media/pic-ux-fix-20-gallery",
                "gha_artifact": "pr19-ui-acceptance-gallery",
            },
            "tip": tip,
            "rc05": "REOPENED",
            "evidence_only_not_acceptance": True,
            "provenance": provenance,
            "viewports": {k: {"width": v["width"], "height": v["height"]} for k, v in AUD_VIEWPORTS.items()},
            "routes": AUD_ROUTES,
            "findings": findings,
            "quality_gates": quality,
            "preview": preview.name,
            "captured_at_unix": int(time.time()),
            "png_count": len(list(OUT.rglob("*.png"))),
        }
        (OUT / "manifest.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(
            f"AUD-RC gallery={OUT} tip={tip} pngs={report['png_count']} preview={preview.name}",
            flush=True,
        )
        if report["png_count"] < 25:
            raise SystemExit(f"expected >=25 screenshots, got {report['png_count']}")
    finally:
        gha.stop_app(proc)


if __name__ == "__main__":
    main()
