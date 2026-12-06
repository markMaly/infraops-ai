# Continuous inspection site migration (AUD-002 / AUD-016)

Continuous inspection enrollment now **requires** an explicit `site` for every target:

```json
{
  "target": "dns1",
  "site": "bernolakovo",
  "checks": ["dns_resolution"],
  "criticality": "high",
  "interval_seconds": 60
}
```

Allowed sites: `bernolakovo`, `malachov`, `shared`.

## Why

Schedule and latest-snapshot tables previously keyed only by `target`. Identical hostnames at Bernolákovo and Malachov collided.

## Upgrade behavior

1. On first open after upgrade, legacy `continuous_inspection_latest` / `_schedule` tables that lack `site` are renamed to `*_legacy`.
2. Ambiguous rows are copied into `continuous_inspection_ambiguous` with reason `missing_site_on_upgrade`.
3. Ambiguous legacy identities are **not** assigned to a site automatically.
4. New observations are written only under the composite key `(site, target)`.
5. Observation maps should use canonical keys `"{site}:{target}"` (nested `{site: {target: ...}}` is also accepted). Target-only keys are accepted only when that target is unique in the enrollment.

## Operator steps

1. Update `INFRAOPS_CONTINUOUS_INSPECTION_ENROLLMENT` so every entry includes the correct site.
2. Restart the agent after deploying the schema-capable build.
3. Review `/continuous-inspection` (or snapshot API) `ambiguous_legacy` entries and re-enroll devices intentionally.
4. Do not delete fencing history, incident memory, or ambiguous quarantine rows to “clean up” an upgrade.

## Fail-closed rules

- Missing `site` in enrollment → configuration validation error.
- Unknown site string → configuration validation error.
- Healthy-but-unverified observations (`evidence` not `True`) never close incidents.
- Active physical write ownership blocks continuous-inspection auto-close.
