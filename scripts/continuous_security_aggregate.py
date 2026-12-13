#!/usr/bin/env python3
"""AUD-R3-08: aggregate continuous security findings for operators + JARVIS briefing.

Never auto-merges or auto-deploys. Emits actionable summaries only.
"""
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_json(path: Path) -> dict | list | None:
    if not path.is_file() or path.stat().st_size == 0:
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def _severity_counts_from_trivy(payload: dict | None) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    if not isinstance(payload, dict):
        return counts
    for result in payload.get("Results") or []:
        for item in result.get("Vulnerabilities") or []:
            sev = str(item.get("Severity") or "UNKNOWN").upper()
            counts[sev] = counts.get(sev, 0) + 1
    return counts


def aggregate(evidence_dir: Path) -> dict:
    dep = _load_json(evidence_dir / "dependency-findings-summary.json")
    container = _load_json(evidence_dir / "container-findings-summary.json")
    production = _load_json(evidence_dir / "production-digest-findings-summary.json")
    staging = _load_json(evidence_dir / "trivy-image.json")
    prod_vuln = _load_json(evidence_dir / "trivy-production-image-vuln.json")
    digest_bind = _load_json(ROOT / "docs" / "aud-r2-02-production-image-digest.json")

    jobs = {
        "dependency_audit": {
            "status": "present" if dep is not None else "missing",
            "summary": dep,
        },
        "staging_container_scan": {
            "status": "present" if container is not None else "missing",
            "summary": container,
            "severity_counts": _severity_counts_from_trivy(
                staging if isinstance(staging, dict) else None
            ),
        },
        "production_digest_scan": {
            "status": "present" if production is not None else "missing",
            "summary": production,
            "severity_counts": _severity_counts_from_trivy(
                prod_vuln if isinstance(prod_vuln, dict) else None
            ),
            "bound_image_id": (
                ((digest_bind or {}) if isinstance(digest_bind, dict) else {})
                .get("image", {})
                .get("id")
            ),
        },
    }

    actionable: list[dict] = []
    for name, row in jobs.items():
        summary = row.get("summary") if isinstance(row.get("summary"), dict) else {}
        finding_count = summary.get("finding_count")
        if isinstance(finding_count, int) and finding_count > 0:
            actionable.append(
                {
                    "lane": name,
                    "finding_count": finding_count,
                    "action": "review_findings_manually_no_auto_merge",
                }
            )
        sev = row.get("severity_counts") if isinstance(row.get("severity_counts"), dict) else {}
        crit_high = int(sev.get("CRITICAL") or 0) + int(sev.get("HIGH") or 0)
        if crit_high:
            actionable.append(
                {
                    "lane": name,
                    "critical_high": crit_high,
                    "action": "triage_crit_high_no_waive_no_auto_deploy",
                }
            )

    failed_lanes = [
        name
        for name, row in jobs.items()
        if row.get("status") == "missing"
        or (
            isinstance(row.get("summary"), dict)
            and row["summary"].get("scan_failed") is True
        )
    ]

    return {
        "schema": 1,
        "purpose": "aud_r3_08_continuous_security_aggregate",
        "generated_at": utc_now(),
        "timezone_note": "Europe/Bratislava for operator briefing; timestamps UTC",
        "auto_merge": False,
        "auto_deploy": False,
        "waived_critical_high": False,
        "failed_lane_does_not_block_siblings": True,
        "jobs": jobs,
        "failed_or_missing_lanes": failed_lanes,
        "actionable": actionable,
        "github_run_id": os.environ.get("GITHUB_RUN_ID"),
        "git_sha": os.environ.get("GITHUB_SHA"),
    }


def briefing_panel(aggregate_payload: dict) -> dict:
    """JARVIS daily-briefing shaped security posture panel (advisory only)."""
    actionable = aggregate_payload.get("actionable") or []
    jobs = aggregate_payload.get("jobs") or {}
    prod = jobs.get("production_digest_scan") or {}
    staging = jobs.get("staging_container_scan") or {}
    return {
        "feature": "AUD-R3-08",
        "authority": "none",
        "invented_data": False,
        "auto_merge": False,
        "auto_deploy": False,
        "waived_critical_high": False,
        "headline": (
            "Security scans need review"
            if actionable
            else "Continuous security scans reported no actionable Crit/High aggregate"
        ),
        "actionable_count": len(actionable),
        "actionable": actionable[:20],
        "production_image_id": prod.get("bound_image_id"),
        "production_severity_counts": prod.get("severity_counts"),
        "staging_severity_counts": staging.get("severity_counts"),
        "failed_or_missing_lanes": aggregate_payload.get("failed_or_missing_lanes") or [],
        "generated_at": aggregate_payload.get("generated_at"),
        "note": (
            "CI aggregate feed for /daily-briefing security_posture panel. "
            "Never authorizes merge, deploy, or CVE waive."
        ),
    }


def write_github_summary(aggregate_payload: dict, briefing: dict, path: Path) -> None:
    lines = [
        "## Continuous security aggregate (AUD-R3-08)",
        "",
        f"- Generated: `{aggregate_payload.get('generated_at')}`",
        f"- Auto-merge: **false** · Auto-deploy: **false**",
        f"- Actionable items: **{briefing.get('actionable_count', 0)}**",
        f"- Failed/missing lanes (siblings still ran): "
        f"`{', '.join(aggregate_payload.get('failed_or_missing_lanes') or []) or 'none'}`",
        "",
        "### Actionable",
        "",
    ]
    if not briefing.get("actionable"):
        lines.append("_None in aggregate._")
    else:
        for row in briefing.get("actionable") or []:
            lines.append(f"- `{json.dumps(row, sort_keys=True)}`")
    lines.extend(
        [
            "",
            "### Production digest",
            "",
            f"- Bound image Id: `{briefing.get('production_image_id')}`",
            f"- Severity counts: `{json.dumps(briefing.get('production_severity_counts') or {})}`",
            "",
            "_Review manually. Do not auto-merge or auto-deploy._",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        default=ROOT / "security-evidence",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "security-evidence" / "continuous-security-aggregate.json",
    )
    parser.add_argument(
        "--briefing-out",
        type=Path,
        default=ROOT / "security-evidence" / "jarvis-daily-briefing-security.json",
    )
    args = parser.parse_args()
    args.evidence_dir.mkdir(parents=True, exist_ok=True)
    payload = aggregate(args.evidence_dir)
    briefing = briefing_panel(payload)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    args.briefing_out.write_text(json.dumps(briefing, indent=2) + "\n", encoding="utf-8")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        write_github_summary(payload, briefing, Path(summary))
    print(
        json.dumps(
            {
                "status": "PASS",
                "actionable_count": briefing.get("actionable_count"),
                "out": str(args.out),
                "briefing_out": str(args.briefing_out),
                "auto_merge": False,
                "auto_deploy": False,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
