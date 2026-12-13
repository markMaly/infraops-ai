# ACCESSIBILITY_REPORT.md — stub (Phase E pending approval)

**Status:** Placeholder. Full audit after concept implementation.

## Known risks (as-built)
- Status chips rely heavily on color (`.ds-status` tones)
- Collapsed sidebar first-letter labels are not accessible names
- Mobile bottom nav OK for hit targets; More drawer needs focus trap verification
- Command palette focus management needs re-check in new shell
- Login gate: ensure error text linked to fields (`aria-describedby`)

## Phase E plan
1. Keyboard map for chosen concept
2. Contrast audit on locked tokens (WCAG AA target)
3. Screen-reader pass: health, incident detail, chat, topology summary alternative
4. `prefers-reduced-motion` for concept motions
