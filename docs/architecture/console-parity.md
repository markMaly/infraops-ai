# Operations console parity

This matrix compares the legacy `ui/index.html` screens with the React console on `feature/smart-operations-console`. Hash routes stay compatible with `/#home`. Browser evidence is recorded by `scripts/console_browser_quality.py`. `production_go` remains false.

| Legacy screen | React route | Status | Notes |
| --- | --- | --- | --- |
| Home | `#home` | PARTIAL | Overview, movable widgets, Slovak labels, and honesty copy are present. Full legacy widget set is not identical. |
| Infrastructure | `#infrastructure` | PARTIAL | Topology uses React Flow. Inventory is the enrolled catalog. |
| Jarvis | `#jarvis` | PARTIAL | Chat posts to `/chat`. Session list from the legacy console is not fully rebuilt. |
| Incidents | `#incidents` | PARTIAL | TanStack Table and Virtual render `/incident-center`. |
| Incident intelligence | `#intelligence` | PARTIAL | Advisory investigation workspace. Execute stays disabled. |
| Approvals | `#approvals` | PARTIAL | Structured read of `/approvals`. |
| Knowledge | `#knowledge` | PARTIAL | Structured read of `/knowledge`. |
| Budget | `#budget` | PARTIAL | Structured read of `/budget`. |
| Settings | `#settings` | PARTIAL | Theme, density, and cache status. Not every legacy settings section is a dedicated form. |
| Internet / DNS / AI | `#internet` `#dns` `#ai` | PARTIAL | Live API reads with honesty fallbacks. |
| Integrations | `#integrations` | PARTIAL | Guided wizard steps. Secrets stay hidden. |
| Diagnostics and explorers | `#diagnostics` `#packetpath` `#dnsresolve` | PARTIAL | Structured API pages. |
| Simulation, replay, memory | `#simulation` `#replay` `#opmemory` | PARTIAL | Structured API pages. |
| Offline, watchdog, recovery package | `#offline` `#watchdog` `#recpackage` | PARTIAL | Structured API pages. |
| Automation, profiles, maintenance | `#automation` `#profiles` `#maintprep` | PARTIAL | Structured API pages. |
| Platform health and readiness | `#plathealth` `#readiness` | PARTIAL | Structured API pages. |
| Problems, Jira, timeline, resolutions | `#problems` `#jira` `#timeline` `#resolutions` | PARTIAL | Workspace APIs. |
| Topology | `#topology` | PARTIAL | React Flow map. |
| Monitoring | `#monitoring` | PARTIAL | ECharts monitoring page. |
| Credentials | `#credentials` | PARTIAL | NordPass references only. |
| Cache | `#cache` | PARTIAL | Cache diagnostics page. |
| Deployment and automations | `#deployment` `#automations` | PARTIAL | Emergency Stop control is present. Production deploy stays unauthorized. |
| More | `#more` | IMPLEMENTED | Links to the remaining screens. |

Storybook stories live under `ui/src/stories` and are development-only. They are not copied into the production image.
