# Operations console parity

This matrix compares the legacy `ui/index.html` screens with the React console on `feature/smart-operations-console`. Hash routes stay compatible with `/#home`. Browser evidence is recorded by `scripts/console_browser_quality.py`. Committed pixel baselines live under `ui/visual-baselines` and are compared by `scripts/console_visual_baseline.py`. `production_go` remains false.

| Legacy screen | React route | Status | Notes |
| --- | --- | --- | --- |
| Home | `#home` | PARTIAL | Overview, movable widgets, Slovak labels, and honesty copy are present. Full legacy widget set is not identical. |
| Infrastructure | `#infrastructure` | PARTIAL | Topology uses React Flow. The in-page Topology control keeps the accessible name `Topology` while the visible label follows i18n. Inventory is the enrolled catalog. |
| Jarvis | `#jarvis` | PARTIAL | Chat posts to `/chat`. Session buttons read `/sessions`. Legacy session management is not fully rebuilt. |
| Incidents | `#incidents` | PARTIAL | TanStack Table and Virtual render `/incident-center`. |
| Incident intelligence | `#intelligence` | PARTIAL | Advisory investigation workspace. Execute stays disabled. |
| Approvals | `#approvals` | PARTIAL | Dedicated approvals list. Console approval does not start a production change. |
| Knowledge | `#knowledge` | PARTIAL | Dedicated knowledge list. |
| Budget | `#budget` | PARTIAL | Dedicated budget figures from `/budget`. |
| Settings | `#settings` | PARTIAL | Theme, density, cache status, and section navigation. Not every legacy settings section is a dedicated form. |
| Internet / DNS / AI | `#internet` `#dns` `#ai` | PARTIAL | Dedicated honesty pages with live API reads. |
| Integrations | `#integrations` | PARTIAL | Guided wizard steps. Secrets stay hidden. |
| Diagnostics and explorers | `#diagnostics` `#packetpath` `#dnsresolve` | PARTIAL | Dedicated honesty pages with current evidence tables. |
| Simulation, replay, memory | `#simulation` `#replay` `#opmemory` | PARTIAL | Dedicated honesty pages. Simulation stays a prediction. |
| Offline, watchdog, recovery package | `#offline` `#watchdog` `#recpackage` | PARTIAL | Dedicated honesty pages. |
| Automation, profiles, maintenance | `#automation` `#profiles` `#maintprep` | PARTIAL | Dedicated honesty pages. Automation stays disabled until approval. |
| Platform health and readiness | `#plathealth` `#readiness` | PARTIAL | Dedicated honesty pages. `production_go` remains false. |
| Problems, Jira, timeline, resolutions | `#problems` `#jira` `#timeline` `#resolutions` | PARTIAL | Dedicated workspace pages. Historical success never authorizes execution. |
| Topology | `#topology` | PARTIAL | React Flow map. |
| Monitoring | `#monitoring` | PARTIAL | ECharts monitoring page. |
| Credentials | `#credentials` | PARTIAL | NordPass references only. |
| Cache | `#cache` | PARTIAL | Cache diagnostics page. |
| Deployment and automations | `#deployment` `#automations` | PARTIAL | Emergency Stop control is present. Production deploy stays unauthorized. |
| More | `#more` | IMPLEMENTED | Links to the remaining screens. |

Storybook stories live under `ui/src/stories` and are development-only. They are not copied into the production image.
