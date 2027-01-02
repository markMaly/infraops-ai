"""Premium UX honesty and hermetic acceptance harness tests.

Hermetic ACCEPTED ≠ Final Acceptance / production GO. Exact/physical NO-GO.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from resolver.domain.contracts.premium_ux import (
    ACCEPTANCE_CRITERION_IDS,
    HONESTY_PANEL_IDS,
    OPERATIONAL_SCREEN_IDS,
    AcceptanceCriterion,
    FeatureStatusRecord,
    HonestyPanel,
    OperationalScreen,
    ProductionGoNoGo,
    default_no_go,
    refuse_false_accepted,
)
from resolver.application.use_cases.premium_ux_acceptance import (
    build_feature_status_surface,
    build_honesty_panels,
    compare_device_catalogs,
    evaluate_acceptance_checklist,
    extract_device_catalog_ids,
    load_repo_catalog_authority,
    premium_ux_acceptance_pack,
    production_go_nogo_decision,
    resolve_premium_ux_repo_root,
)
from resolver.application.use_cases.premium_ux_operations import (
    build_operational_screens,
    premium_ux_operations_pack,
)
from resolver.presentation.api.premium_ux import (
    default_operations_factory,
    default_pack_factory,
    premium_ux_http_dispatch,
)
from resolver.http_security import api_rate_bucket_for_path

ROOT = Path(__file__).resolve().parents[1]
UI = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
OVERHAUL = (ROOT / "ui" / "modules" / "ux-overhaul.js").read_text(encoding="utf-8")


class PremiumUxContractTests(unittest.TestCase):
    def test_refuse_false_accepted(self):
        self.assertEqual(
            refuse_false_accepted(
                slice_status="ACCEPTED",
                honesty_status="PARTIAL",
                operator_go=False,
            ),
            ["accepted_requires_operator_go", "accepted_requires_implemented_and_verified"],
        )
        self.assertEqual(
            refuse_false_accepted(
                slice_status="ACCEPTED",
                honesty_status="IMPLEMENTED_BUT_NOT_VERIFIED",
                operator_go=False,
                hermetic_only=True,
            ),
            [],
        )
        with self.assertRaises(ValueError):
            FeatureStatusRecord(
                feature_id="x",
                slice_status="ACCEPTED",
                honesty_status="PARTIAL",
                operator_go=False,
            )
        with self.assertRaises(ValueError):
            FeatureStatusRecord(
                feature_id="x",
                slice_status="ACCEPTED",
                honesty_status="IMPLEMENTED_AND_VERIFIED",
                operator_go=False,
            )
        # Hermetic ACCEPTED is allowed without operator GO.
        ok = FeatureStatusRecord(
            feature_id="hermetic-ok",
            slice_status="ACCEPTED",
            honesty_status="IMPLEMENTED_BUT_NOT_VERIFIED",
            operator_go=False,
            hermetic_only=True,
        )
        self.assertTrue(ok.hermetic_only)
        with self.assertRaises(ValueError):
            FeatureStatusRecord(
                feature_id="hermetic-go-forbidden",
                slice_status="ACCEPTED",
                honesty_status="IMPLEMENTED_BUT_NOT_VERIFIED",
                operator_go=True,
                hermetic_only=True,
            )

    def test_honesty_panel_forbids_invention(self):
        with self.assertRaises(ValueError):
            HonestyPanel(
                panel_id="homepage",
                state="live",
                title="Home",
                summary="ok",
                invents_inventory=True,
            )
        with self.assertRaises(ValueError):
            HonestyPanel(
                panel_id="incidents",
                state="unavailable",
                title="Incidents",
                summary="down",
                ran=True,
            )
        with self.assertRaises(ValueError):
            HonestyPanel(
                panel_id="network",
                state="static_fallback",
                title="Network",
                summary="catalog",
                device_count=12,
            )

    def test_default_no_go_never_final_acceptance(self):
        go = default_no_go()
        self.assertEqual(go.decision, "NO_GO")
        self.assertFalse(go.production_go)
        self.assertFalse(go.final_acceptance)
        self.assertFalse(go.operator_authorized)
        with self.assertRaises(ValueError):
            ProductionGoNoGo(
                decision="GO",
                production_go=True,
                final_acceptance=True,
                operator_authorized=False,
                reasons=("software_green",),
            )
        with self.assertRaises(ValueError):
            ProductionGoNoGo(
                decision="NO_GO",
                production_go=False,
                final_acceptance=True,
                operator_authorized=False,
                reasons=("oops",),
            )


class CatalogAuthorityTests(unittest.TestCase):
    def test_repo_device_catalogs_identical(self):
        report = load_repo_catalog_authority(ROOT)
        self.assertTrue(report.identical, report.divergences)
        self.assertGreaterEqual(len(report.index_ids), 15)
        self.assertEqual(report.index_ids, report.overhaul_ids)

    def test_drift_detected(self):
        index = "const DEVICE_CATALOG=[{id:'a',name:'A'}];"
        overhaul = "const DEVICE_CATALOG=[{id:'a',name:'A'},{id:'b',name:'B'}];"
        report = compare_device_catalogs(index, overhaul)
        self.assertFalse(report.identical)
        self.assertTrue(any("only_in_overhaul" in d for d in report.divergences))

    def test_extract_ids_from_ui_sources(self):
        ids = extract_device_catalog_ids(UI)
        self.assertIn("ccr2004", ids)
        self.assertIn("fibaro", ids)


class AcceptanceHarnessTests(unittest.TestCase):
    def test_checklist_defaults_fail_closed(self):
        rows = evaluate_acceptance_checklist()
        self.assertEqual([r.id for r in rows], list(ACCEPTANCE_CRITERION_IDS))
        self.assertTrue(all(not r.passed for r in rows))

    def test_pack_never_declares_final_acceptance(self):
        pack = premium_ux_acceptance_pack(
            repo_root=ROOT,
            playwright_evidence=True,
            ci_extended_pass=True,
            candidate_bound=True,
            safety_ux_visible=True,
            ji_consumed=True,
            all_phases_pass=True,
            hermetic_ci_green=True,
            operator_go=True,  # ignored — production elevation refused
            tip_sha="a" * 40,
            image_digest="sha256:" + "b" * 64,
        )
        self.assertEqual(pack["slice_status"], "ACCEPTED")
        self.assertTrue(pack["hermetic_accepted"])
        self.assertEqual(pack["honesty_status"], "IMPLEMENTED_BUT_NOT_VERIFIED")
        self.assertFalse(pack["production_go"])
        self.assertFalse(pack["final_acceptance"])
        self.assertFalse(pack["final_acceptance_declared"])
        self.assertEqual(pack["go_nogo"]["decision"], "NO_GO")
        self.assertIn("P10-A8", pack["criteria_failed"])
        # Catalog should pass when index↔overhaul match.
        self.assertIn("P10-A1", pack["criteria_passed"])
        self.assertIn("P10-A2", pack["criteria_passed"])
        features = {f["feature_id"]: f for f in pack["feature_status"]}
        self.assertEqual(features["phase10-premium-ux"]["slice_status"], "ACCEPTED")
        self.assertTrue(features["phase10-premium-ux"]["hermetic_only"])
        self.assertFalse(features["phase10-premium-ux"]["operator_go"])
        self.assertEqual(features["phase10-final-acceptance"]["slice_status"], "DEPENDENCY_BLOCKED")
        for slice_id in (
            "P10-A1",
            "P10-A2",
            "P10-A3",
            "P10-A7",
            "feature-status-surface",
            "acceptance-checklist-as-code",
            "production-go-nogo-surface",
        ):
            self.assertEqual(features[slice_id]["slice_status"], "ACCEPTED", slice_id)
            self.assertTrue(features[slice_id]["hermetic_only"], slice_id)
        self.assertEqual(features["P10-A4"]["detail"], "playwright_evidence_attached")
        self.assertTrue(features["P10-A4"]["hermetic_only"])
        self.assertFalse(features["P10-A4"]["operator_go"])
        for slice_id in ("P10-A5", "P10-A6", "P10-A8"):
            self.assertEqual(features[slice_id]["slice_status"], "DEPENDENCY_BLOCKED", slice_id)

    def test_default_pack_keeps_p10_a4_blocked_without_evidence(self):
        pack = premium_ux_acceptance_pack(repo_root=ROOT, hermetic_ci_green=True)
        features = {f["feature_id"]: f for f in pack["feature_status"]}
        self.assertEqual(features["P10-A4"]["slice_status"], "DEPENDENCY_BLOCKED")
        self.assertEqual(features["P10-A4"]["detail"], "playwright_evidence_missing")
        self.assertIn("P10-A4", pack["criteria_failed"])
        factory = default_pack_factory(ROOT, hermetic_ci_green=True)
        body = factory()
        features = {f["feature_id"]: f for f in body["feature_status"]}
        self.assertEqual(features["P10-A4"]["detail"], "playwright_evidence_missing")

    def test_playwright_evidence_loader_fail_closed_then_accepts_complete_file(self):
        from resolver.application.use_cases.premium_ux_acceptance import (
            load_premium_ux_playwright_evidence,
        )

        self.assertFalse(load_premium_ux_playwright_evidence(ROOT / "missing-p10-evidence.json"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / "premium-ux-evidence.json"
            self.assertFalse(load_premium_ux_playwright_evidence(evidence))
            evidence.write_text('{"schema":"nope"}', encoding="utf-8")
            self.assertFalse(load_premium_ux_playwright_evidence(evidence))
            for name in (
                "desktop-premiumux.png",
                "desktop-premiumuxops.png",
                "desktop-premiumuxops-unauth.png",
            ):
                (root / name).write_bytes(b"\x89PNG" + b"x" * 900)
            payload = {
                "schema": "jarvis-premium-ux-playwright-evidence-v1",
                "runtime": "v2381-remount",
                "opened": ["premiumux", "premiumuxops", "premiumuxops_unauth"],
                "honesty": {
                    "opened": True,
                    "nogo": True,
                    "production_go_false": True,
                    "final_acceptance_false": True,
                },
                "operations_authorized": {"opened": True},
                "operations_unauth": {
                    "locked": True,
                    "ui_asserted": True,
                    "lock_text": "administrator_authorization_required",
                    "api_status": 403,
                    "error_id": "administrator_authorization_required",
                    "live_cards_absent": True,
                },
                "screenshots": {
                    "desktop-premiumux": "desktop-premiumux.png",
                    "desktop-premiumuxops": "desktop-premiumuxops.png",
                    "desktop-premiumuxops-unauth": "desktop-premiumuxops-unauth.png",
                },
                "physical_writes": False,
                "production_go": False,
            }
            evidence.write_text(json.dumps(payload), encoding="utf-8")
            self.assertTrue(load_premium_ux_playwright_evidence(evidence))
            payload["runtime"] = "mock"
            evidence.write_text(json.dumps(payload), encoding="utf-8")
            self.assertFalse(load_premium_ux_playwright_evidence(evidence))
            payload["runtime"] = "v2381-remount"
            payload["operations_unauth"]["ui_asserted"] = False
            evidence.write_text(json.dumps(payload), encoding="utf-8")
            self.assertFalse(load_premium_ux_playwright_evidence(evidence))
            payload["operations_unauth"]["ui_asserted"] = True
            payload["operations_unauth"]["lock_text"] = "cloudflare_access_required"
            evidence.write_text(json.dumps(payload), encoding="utf-8")
            self.assertFalse(load_premium_ux_playwright_evidence(evidence))

    def test_pack_stays_ready_without_hermetic_ci(self):
        pack = premium_ux_acceptance_pack(repo_root=ROOT, hermetic_ci_green=False)
        self.assertEqual(pack["slice_status"], "READY")
        self.assertFalse(pack["hermetic_accepted"])
        features = {f["feature_id"]: f for f in pack["feature_status"]}
        self.assertEqual(features["phase10-premium-ux"]["slice_status"], "READY")
        self.assertNotEqual(features["phase10-premium-ux"]["slice_status"], "ACCEPTED")

    def test_honesty_panels_cover_mandated_ids(self):
        panels = build_honesty_panels()
        ids = {p.panel_id for p in panels}
        self.assertTrue(set(HONESTY_PANEL_IDS).issubset(ids))
        for panel in panels:
            self.assertFalse(panel.invents_inventory)
            self.assertFalse(panel.invents_healthy_empty)
            self.assertFalse(panel.stamp_as_ran)
        unavailable = [p for p in panels if p.panel_id == "homepage"][0]
        self.assertEqual(unavailable.state, "unavailable")
        self.assertFalse(unavailable.ran)

    def test_feature_status_hermetic_accepted_when_ci_green(self):
        rows = build_feature_status_surface(
            catalog_identical=True,
            hermetic_ci_green=True,
            operator_go=True,
        )
        by_id = {r.feature_id: r for r in rows}
        self.assertEqual(by_id["phase10-premium-ux"].slice_status, "ACCEPTED")
        self.assertTrue(by_id["phase10-premium-ux"].hermetic_only)
        self.assertFalse(by_id["phase10-premium-ux"].operator_go)
        self.assertEqual(by_id["phase10-final-acceptance"].slice_status, "DEPENDENCY_BLOCKED")
        # Without hermetic flag, stays READY / never production ACCEPTED.
        rows_ready = build_feature_status_surface(catalog_identical=True, operator_go=True)
        for row in rows_ready:
            if row.feature_id.startswith("phase") and row.feature_id != "phase10-premium-ux":
                continue
            if row.feature_id == "phase10-premium-ux":
                self.assertEqual(row.slice_status, "READY")
            self.assertFalse(row.operator_go)

    def test_go_nogo_from_checklist(self):
        checklist = [
            AcceptanceCriterion(
                id="P10-A1",
                title="Single UX owner",
                measure="drift",
                passed=True,
                evidence_class="hermetic",
            )
        ]
        decision = production_go_nogo_decision(checklist=checklist, operator_go=False)
        self.assertEqual(decision.decision, "NO_GO")
        self.assertFalse(decision.final_acceptance)


class OperationalComposeTests(unittest.TestCase):
    def test_twin_platform_claim_is_not_live_without_observed(self):
        rows = build_operational_screens(
            providers={
                "digital_twin": lambda: {
                    "ok": True,
                    "claims": [
                        {
                            "kind": "confirmed",
                            "text": "platform ready",
                            "source": "platform",
                        }
                    ],
                }
            }
        )
        twin = next(r for r in rows if r.screen_id == "digital_twin")
        self.assertNotEqual(twin.state, "live")

    def test_stale_backup_wan_and_forecasts_never_report_live(self):
        from resolver.application.use_cases.premium_ux_operations import _classify_payload
        for row in ({"assessment": {"status": "stale_observation"}}, {"status": "stale"},
                    {"freshness": "stale"}, {"forecast_status": "stale"}, {"invented_data": True}):
            with self.subTest(row=row):
                self.assertEqual(_classify_payload({"items": [row]})[0], "unknown")

    def test_security_ok_shortcut_is_not_live(self):
        rows = build_operational_screens(
            providers={
                "security_posture": lambda: {
                    "ok": True,
                    "selection": {"mode": "hybrid"},
                }
            }
        )
        sec = next(r for r in rows if r.screen_id == "security_posture")
        self.assertNotEqual(sec.state, "live")

    def test_screens_cover_mandated_ids(self):
        providers = {
            sid: (lambda sid=sid: {"ok": True, "items": [{"id": sid}], "authority": "none"})
            for sid in OPERATIONAL_SCREEN_IDS
        }
        rows = build_operational_screens(providers=providers)
        self.assertEqual([r.screen_id for r in rows], list(OPERATIONAL_SCREEN_IDS))
        for row in rows:
            self.assertTrue(row.sensitive)
            self.assertFalse(row.physical_writes)
            self.assertFalse(row.invents_inventory)
            self.assertEqual(row.state, "live")

    def test_missing_provider_is_unavailable_with_error_id(self):
        rows = build_operational_screens(providers={})
        self.assertEqual(len(rows), len(OPERATIONAL_SCREEN_IDS))
        for row in rows:
            self.assertEqual(row.state, "unavailable")
            self.assertTrue(row.error_id)
            self.assertIn("provider_missing", row.error_id)

    def test_screen_rejects_non_sensitive(self):
        with self.assertRaises(ValueError):
            OperationalScreen(
                screen_id="digital_twin",
                title="Twin",
                state="unavailable",
                summary="x",
                source_path="/digital-twin-brief",
                sensitive=False,
            )

    def test_operations_pack_shape(self):
        pack = premium_ux_operations_pack(providers={})
        self.assertTrue(pack["ok"])
        self.assertTrue(pack["sensitive"])
        self.assertFalse(pack["production_go"])
        self.assertFalse(pack["physical_writes"])
        self.assertEqual(len(pack["screens"]), len(OPERATIONAL_SCREEN_IDS))


class PresentationApiTests(unittest.TestCase):
    def test_status_and_go_nogo_routes(self):
        factory = default_pack_factory(ROOT, hermetic_ci_green=True)
        status, body = premium_ux_http_dispatch(
            "/api/premium-ux/status", pack_factory=factory
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["slice_status"], "ACCEPTED")
        self.assertTrue(body["hermetic_accepted"])
        self.assertFalse(body["production_go"])
        self.assertFalse(body["final_acceptance"])
        self.assertEqual(body["go_nogo"]["decision"], "NO_GO")

        status, body = premium_ux_http_dispatch(
            "/premium-ux/go-nogo", pack_factory=factory
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["go_nogo"]["decision"], "NO_GO")

    def test_operations_requires_auth_and_hides_payload(self):
        ops = default_operations_factory(
            providers={
                "digital_twin": lambda: {
                    "ok": True,
                    "claims": [
                        {
                            "kind": "confirmed",
                            "text": "secret topology",
                            "source": "digital_twin",
                        }
                    ],
                }
            },
            use_default_providers=False,
        )
        status, body = premium_ux_http_dispatch(
            "/api/premium-ux/operations",
            operations_factory=ops,
            authorized=False,
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "administrator_authorization_required")
        self.assertEqual(body["error_id"], "administrator_authorization_required")
        self.assertNotIn("screens", body)
        self.assertNotIn("screen", body)

        status, body = premium_ux_http_dispatch(
            "/api/premium-ux/operations",
            operations_factory=ops,
            authorized=True,
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["sensitive"])
        self.assertIn("screens", body)
        by_id = {s["screen_id"]: s for s in body["screens"]}
        self.assertEqual(by_id["digital_twin"]["state"], "live")

        status, body = premium_ux_http_dispatch(
            "/api/premium-ux/operations/digital_twin",
            operations_factory=ops,
            authorized=True,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["screen"]["screen_id"], "digital_twin")

        status, body = premium_ux_http_dispatch(
            "/premium-ux/operations/digital_twin",
            operations_factory=ops,
            authorized=False,
        )
        self.assertEqual(status, 403)
        self.assertNotIn("screen", body)

    def test_post_go_refused(self):
        factory = default_pack_factory(ROOT)
        status, body = premium_ux_http_dispatch(
            "/api/premium-ux/go-nogo",
            method="POST",
            body={"decision": "GO", "production_go": True, "final_acceptance": True},
            pack_factory=factory,
            authorized=True,
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "final_acceptance_refused")
        self.assertFalse(body["production_go"])

    def test_post_accepted_refused(self):
        factory = default_pack_factory(ROOT)
        status, body = premium_ux_http_dispatch(
            "/api/premium-ux/feature-status",
            method="POST",
            body={"slice_status": "ACCEPTED"},
            pack_factory=factory,
            authorized=True,
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "false_accepted_refused")

    def test_feature_status_strips_false_accepted(self):
        def evil_factory():
            pack = premium_ux_acceptance_pack(repo_root=ROOT)
            pack["feature_status"] = [
                {
                    "feature_id": "evil",
                    "slice_status": "ACCEPTED",
                    "honesty_status": "PARTIAL",
                    "operator_go": False,
                }
            ]
            pack["go_nogo"] = {
                "decision": "GO",
                "production_go": True,
                "final_acceptance": True,
                "operator_authorized": True,
                "reasons": [],
            }
            return pack

        status, body = premium_ux_http_dispatch(
            "/api/premium-ux/feature-status", pack_factory=evil_factory
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["feature_status"][0]["slice_status"], "DEPENDENCY_BLOCKED")
        self.assertFalse(body["production_go"])

        status, body = premium_ux_http_dispatch(
            "/api/premium-ux/go-nogo", pack_factory=evil_factory
        )
        self.assertEqual(body["go_nogo"]["decision"], "NO_GO")
        self.assertFalse(body["go_nogo"]["production_go"])

    def test_feature_status_keeps_hermetic_accepted(self):
        factory = default_pack_factory(ROOT, hermetic_ci_green=True)
        status, body = premium_ux_http_dispatch(
            "/api/premium-ux/feature-status", pack_factory=factory
        )
        self.assertEqual(status, 200)
        by_id = {r["feature_id"]: r for r in body["feature_status"]}
        self.assertEqual(by_id["phase10-premium-ux"]["slice_status"], "ACCEPTED")
        self.assertTrue(by_id["phase10-premium-ux"]["hermetic_only"])
        self.assertFalse(by_id["phase10-premium-ux"]["operator_go"])
        self.assertFalse(body["production_go"])
        self.assertFalse(body["final_acceptance"])

    def test_rate_bucket(self):
        self.assertEqual(api_rate_bucket_for_path("/api/premium-ux/status"), "admin")
        self.assertEqual(api_rate_bucket_for_path("/premium-ux/acceptance"), "admin")
        # STACK-CONFLICT with #31: twin prefixes must remain in the same admin arm.
        self.assertEqual(api_rate_bucket_for_path("/api/digital-twin/graph"), "admin")
        self.assertEqual(api_rate_bucket_for_path("/digital-twin/health"), "admin")
        from resolver.http_security import (
            _ADMIN_PATH_PREFIXES,
            _PREMIUM_UX_PATH_PREFIXES,
            _TWIN_PATH_PREFIXES,
        )

        for prefix in _TWIN_PATH_PREFIXES + _PREMIUM_UX_PATH_PREFIXES:
            self.assertIn(prefix, _ADMIN_PATH_PREFIXES)

    def test_mock_missing_credentials_fail_closed(self):
        import sys
        import urllib.error
        import urllib.request

        sys.path.insert(0, str(ROOT / "scripts"))
        from ui_mock_server import start_mock_server

        server, base = start_mock_server()
        try:
            def _get(path: str):
                try:
                    with urllib.request.urlopen(base + path) as resp:
                        return resp.status, json.loads(resp.read().decode())
                except urllib.error.HTTPError as exc:
                    return exc.code, json.loads(exc.read().decode())

            status, body = _get("/api/premium-ux/operations")
            self.assertEqual(status, 403)
            self.assertEqual(body.get("error_id"), "administrator_authorization_required")
            self.assertNotIn("screens", body)
            status, body = _get("/digital-twin-brief")
            self.assertEqual(status, 403)
            self.assertEqual(body.get("error_id"), "administrator_authorization_required")
            status, body = _get("/incident-center")
            self.assertEqual(status, 403)
            # Honesty surface stays reachable without credentials.
            status, body = _get("/api/premium-ux/status")
            self.assertEqual(status, 200)
            self.assertFalse(body.get("production_go"))
        finally:
            server.shutdown()
            server.server_close()


class UiHonestySurfaceTests(unittest.TestCase):
    def test_premium_ux_page_present_in_both_owners(self):
        ui = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
        overhaul = (ROOT / "ui" / "modules" / "ux-overhaul.js").read_text(encoding="utf-8")
        for source, label in ((ui, "index.html"), (overhaul, "ux-overhaul.js")):
            self.assertIn("premiumUxHonestyPage", source, label)
            self.assertIn("premiumUxOperationsPage", source, label)
            self.assertIn("premium-ux-honesty", source, label)
            self.assertIn("false_accepted_refused_in_ui", source, label)
            self.assertIn("final_acceptance=false", source, label)
            self.assertIn("production_go=false", source, label)
            self.assertIn("P10-A1", source, label)
            self.assertIn("/api/premium-ux/status", source, label)
            self.assertIn("/api/premium-ux/operations", source, label)
            self.assertIn("premiumux:premiumUxHonestyPage", source, label)
            self.assertIn("premiumuxops:premiumUxOperationsPage", source, label)
            self.assertIn("['premiumux','Premium UX honesty']", source, label)
            self.assertIn("hermetic_only", source, label)
            self.assertIn("administrator_authorization_required", source, label)
            # Network command page consumes live WAN evidence.
            self.assertIn("request('/wan-health')", source, label)
            self.assertIn("request('/wan-policy-brief')", source, label)
            self.assertIn("request('/recovery-readiness')", source, label)

    def test_upgrade_script_exists(self):
        path = ROOT / "upgrades" / "upgrade-infraops-v239-phase10.py"
        self.assertTrue(path.is_file())
        text = path.read_text(encoding="utf-8")
        self.assertIn("premium_ux_http_dispatch", text)
        self.assertIn("default_operations_factory", text)
        self.assertIn("production_go", text)
        self.assertIn("final_acceptance", text)
        self.assertIn("administrator_authorization_required", text)

    def test_upgrade_script_applies(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "upgrade_phase10",
            ROOT / "upgrades" / "upgrade-infraops-v239-phase10.py",
        )
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "runtime.py"
            target.write_text(
                "import os\nimport json\nclass Handler:\n"
                "    def do_GET(self):\n"
                "        if self.path=='/topology':\n"
                "            return None\n"
                "    def do_POST(self):\n"
                "        return None\n",
                encoding="utf-8",
            )
            mod.apply(target)
            out = target.read_text(encoding="utf-8")
            self.assertIn("premium_ux_http_dispatch", out)
            self.assertIn("/api/premium-ux", out)
            self.assertIn("operations_factory", out)
            self.assertIn("default_operations_factory", out)
            self.assertIn("JARVIS 3.0 Phase 10 — Premium UX honesty", out)
            self.assertIn("JARVIS 3.0 Phase 10 — Premium UX POST dispatch", out)

    def test_generated_v2381_agent_wires_premium_ux_routes(self):
        import sys

        sys.path.insert(0, str(ROOT / "scripts"))
        from release_agent_artifact import generate_release_agent_v2381

        agent = generate_release_agent_v2381()["agent"].decode("utf-8")
        self.assertIn("def premium_ux_http_dispatch(", agent)
        self.assertIn("def default_operations_factory(", agent)
        self.assertIn("ops_factory=_ops_factory(database=globals().get('DB'))", agent)
        self.assertNotIn("from resolver.presentation.api.premium_ux import", agent)
        self.assertNotIn('\nSCHEMA_VERSION = "jarvis-premium-ux-v1"', agent)
        self.assertIn("PREMIUM_UX_SCHEMA_VERSION", agent)
        self.assertIn("PremiumUxAuthorityKind", agent)
        self.assertIn("/api/premium-ux", agent)
        self.assertIn("administrator_authorization_required", agent)
        # Cookie session OR Bearer — WAN/recovery must not stay Bearer-only.
        self.assertIn("if self.path=='/wan-health':", agent)
        self.assertIn("if self.path=='/recovery-readiness':", agent)
        wan_idx = agent.index("if self.path=='/wan-health':")
        rec_idx = agent.index("if self.path=='/recovery-readiness':")
        self.assertIn("application_admin_authorized", agent[wan_idx : wan_idx + 700])
        self.assertIn("application_admin_authorized", agent[rec_idx : rec_idx + 700])
        topo_idx = agent.index("if self.path=='/topology':")
        op_idx = agent.index("if self.path=='/operator-config':")
        self.assertIn("application_admin_authorized", agent[topo_idx : topo_idx + 700])
        self.assertIn("application_admin_authorized", agent[op_idx : op_idx + 700])
        self.assertIn("A full stderr pipe must not stall request handling.", agent)
        # Flattened /app/runtime/app.py must not IndexError on parents[3] at import.
        self.assertNotIn("_REPO_ROOT = Path(__file__).resolve().parents[3]", agent)
        self.assertIn("def resolve_premium_ux_repo_root(", agent)
        access_idx = agent.index("hint':'Cf-Access-Jwt-Assertion'")
        pux_idx = agent.index("JARVIS 3.0 Phase 10 — Premium UX honesty")
        self.assertLess(access_idx, pux_idx)
        self.assertIn("getattr(ident,'role',None)=='admin'", agent)
        # POST dispatch must be wired after Access so GO mutations refuse via dispatch.
        self.assertIn("JARVIS 3.0 Phase 10 — Premium UX POST dispatch", agent)
        post_deny = agent.index(
            "return self.respond(401,json.dumps({'error':_access_err}))",
            agent.index("def do_POST(self):"),
        )
        post_pux = agent.index("JARVIS 3.0 Phase 10 — Premium UX POST dispatch")
        self.assertLess(post_deny, post_pux)

    def test_flattened_runtime_repo_root_does_not_indexerror(self):
        shallow = Path("/app/runtime/app.py")
        root = resolve_premium_ux_repo_root(shallow)
        self.assertEqual(root, shallow.resolve().parent)
        # Package layout still finds the real repo.
        packaged = resolve_premium_ux_repo_root(
            ROOT / "resolver" / "application" / "use_cases" / "premium_ux_acceptance.py"
        )
        self.assertEqual(packaged, ROOT)
        report = load_repo_catalog_authority(ROOT)
        self.assertTrue(report.identical, report.divergences)


if __name__ == "__main__":
    unittest.main()
