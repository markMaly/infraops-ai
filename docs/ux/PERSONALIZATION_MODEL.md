# PERSONALIZATION_MODEL.md — stub (Phase D pending approval)

**Status:** Server preferences are implemented for the operations workspace. Browser `infraops.workspace.v1` remains the migration source and is copied onto the authenticated user once.

## Existing (preserve)
`localStorage` key `infraops.workspace.v1`: workspace name, theme, density, accent, language (en/sk), landing, favorites, widgets, quick actions — **no credentials**.

## Planned model (post visual lock)
- Landing mode: AI-home vs Infra-home vs Hybrid (maps to concept pick)
- Briefing density: narrative · balanced · compact
- Status vocabulary: plain language vs operator technical
- Favorites / pin rail
- Smart Home zone labels
- Accessibility: reduce motion, contrast boost, text size

## Server model
Preferences persist at `/operations-workspace/preferences`, scoped by authenticated user and environment. Supported fields include mode (`SIMPLE`, `ADVANCED`, `NOC`), theme, language, density, landing page, favorites, widgets, saved filters, notification preferences, and opt-in learning. Personalization never hides critical incidents and never grants execution permission.

## Non-goals
- No personalization of safety rails (Emergency Stop always visible when relevant)
- No stored secrets in personalization
