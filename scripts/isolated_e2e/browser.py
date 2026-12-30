"""Render the repository incident component with a persisted lab incident."""
from pathlib import Path


def check_card(incident, run_id, *, executable=None):
    from playwright.sync_api import sync_playwright

    html = (Path(__file__).resolve().parents[2] / "ui" / "index.html").read_text(encoding="utf-8")
    if incident.status != "resolved" or run_id not in incident.evidence_ids:
        return None
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=executable, headless=True)
        try:
            page = browser.new_page(viewport={"width": 390, "height": 844}, service_workers="block")
            item = dict(id=incident.incident_id, title=incident.incident_id,
                        state=incident.status, alert_state=incident.status, remediation_state="repaired",
                        jarvis_activity={"mode": "verified", "headline": run_id})
            origin = "http://isolated.invalid"

            def serve(route):
                if route.request.url == origin + "/":
                    return route.fulfill(content_type="text/html; charset=utf-8", body=html)
                if route.request.url == origin + "/incidents":
                    return route.fulfill(json=[item])
                return route.abort()

            page.route("**/*", serve)
            page.goto(origin + "/", wait_until="domcontentloaded")
            page.evaluate("""async () => {
                const root = document.createElement('main');
                document.body.replaceChildren(root);
                await resolverIncidents(root);
            }""")
            card = page.locator(".incident-center-card").first
            card.wait_for(state="visible", timeout=5000)
            if (card.locator(".incident-card-title").inner_text() != incident.incident_id
                    or card.locator(".resolved-note").inner_text() != run_id
                    or "resolved" not in card.locator(".incident-states").inner_text()
                    or incident.incident_id not in card.locator(".claim-list").inner_text()):
                return None
            return dict(browser="chromium", incident=incident.incident_id, run=run_id,
                        viewport=page.viewport_size, scope="isolated_component")
        finally:
            browser.close()
