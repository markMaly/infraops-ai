# RC-05 — operator visual acceptance index (PR #19)

**Status:** **REOPENED** — awaiting operator PASS or FAIL. Agents cannot close RC-05.  
**This file is a GitHub-visible pointer.** Screenshots and the interactive preview live in the Project store (not in git — docs-only, no Exact rebuild).

**Harness ≠ human visual pass.** GHA `ui-acceptance-gallery`, Playwright, AUTH-G, and tip CI green do **not** accept the look.

Full pack (open in Cursor Context):  
`/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/pr19-rc05-operator-acceptance.md`

## Open these

| # | What | Store path |
|---|------|------------|
| 1 | iPhone home | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media/pic-rc05-human-review/iphone-home.png` |
| 2 | Desktop 1440 Incident Center | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media/pic-rc05-human-review/desktop1440-incidents.png` |
| 3 | Interactive preview (generated-app, not mock) | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media/pic-aud-rc-generated-gallery/generated-app-interactive-preview.html` |

Judge against the lock, not the old Command Center:

- Homepage: `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media/ux-direction/homepage-concept.png`
- Incident Center: `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media/ux-direction/incident-center-concept.png`
- In-repo prototype: [`concepts/locked/index.html`](./concepts/locked/index.html)

## Capture (existing — not recaptured)

| Field | Value |
|-------|--------|
| Lane | GENERATED-APP (`mock_server: false`) |
| UI capture | `44e3369` · gallery pin `b43f775` |
| #19 HEAD at this index | docs successor — **no Exact rebuild** |
| Exact Id | `sha256:f98a2ed9…` (do not rebuild) |

V2.39 is [#23](https://github.com/markMaly/infraops-ai/pull/23) only. Do not merge #19 from this index.
