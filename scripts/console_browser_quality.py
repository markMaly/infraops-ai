#!/usr/bin/env python3
"""Browser axe, visual, and Web Vital checks for the React console."""
from __future__ import annotations

import json
from pathlib import Path

from playwright.sync_api import sync_playwright

from scripts.ui_mock_server import start_mock_server

ROOT = Path(__file__).resolve().parents[1]
AXE = ROOT / "ui" / "node_modules" / "axe-core" / "axe.min.js"
OUT = ROOT / "artifacts" / "console-quality"


def _axe(page):
    page.add_script_tag(path=str(AXE))
    return page.evaluate("async () => await axe.run()")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    server, base = start_mock_server()
    report = {"pages": [], "vitals": {}, "production_go": False}
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.goto(base + "/#home", wait_until="networkidle")
            page.wait_for_selector("h1")
            page.screenshot(path=str(OUT / "home-desktop.png"), full_page=False)
            axe = _axe(page)
            report["pages"].append({
                "route": "#home",
                "violations": len(axe.get("violations") or []),
                "ids": [item.get("id") for item in axe.get("violations") or []],
            })
            vitals = page.evaluate(
                """() => new Promise((resolve) => {
                  const out = { lcp: null, cls: 0, inp: null };
                  try {
                    new PerformanceObserver((list) => {
                      const entries = list.getEntries();
                      const last = entries[entries.length - 1];
                      if (last) out.lcp = last.startTime;
                    }).observe({ type: 'largest-contentful-paint', buffered: true });
                    new PerformanceObserver((list) => {
                      for (const entry of list.getEntries()) {
                        if (!entry.hadRecentInput) out.cls += entry.value;
                      }
                    }).observe({ type: 'layout-shift', buffered: true });
                    new PerformanceObserver((list) => {
                      const last = list.getEntries().at(-1);
                      if (last) out.inp = last.duration;
                    }).observe({ type: 'event', buffered: true, durationThreshold: 16 });
                  } catch (err) {}
                  setTimeout(() => resolve(out), 1500);
                })"""
            )
            report["vitals"] = vitals
            page.click("text=Opravy")
            page.wait_for_timeout(400)
            page.screenshot(path=str(OUT / "incidents-desktop.png"), full_page=False)
            mobile = browser.new_page(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
            mobile.goto(base + "/#home", wait_until="networkidle")
            mobile.wait_for_selector(".widget")
            mobile.screenshot(path=str(OUT / "home-mobile.png"), full_page=False)
            browser.close()
    finally:
        server.shutdown()
        server.server_close()
    (OUT / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    serious = [page for page in report["pages"] if page["violations"]]
    return 1 if serious else 0


if __name__ == "__main__":
    raise SystemExit(main())
