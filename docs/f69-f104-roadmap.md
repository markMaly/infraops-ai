# JARVIS Owner Infrastructure Roadmap (F69–F104)

Branch: `fix/f4-coverage-completion`. Extends F01–F61 for Bernolákovo / Malachov inventory.
Statuses: `done` | `partial` | `planned`. Physical acceptance defaults to `pending`.
Inventory listed in the feature brief is architectural context, not enrollment authorization.

## M13 – Advanced Network Intelligence

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F69 | Automatic Network Device Classification | partial | `device_classification` over ARP/FDB/DHCP/LLDP + OUI |
| F70 | Zyxel Wi-Fi Intelligence | partial | `zyxel_wifi` Nebula OpenAPI adapter (discover capabilities) |
| F71 | Intelligent Wi-Fi Roaming / RF Optimization | partial | `wifi_rf_optimizer` recommendations only |
| F72 | Physical Network Port Intelligence | partial | `port_intelligence` over RouterOS link/FDB evidence |
| F73 | MikroTik Multi-WAN Intelligence | partial | `multiwan_intelligence` extends `wan_health` (no overwrite) |
| F74 | Network Connectivity Investigation | partial | `connectivity_investigation` over troubleshooting + locate |

## M14 – Smart Home Intelligence

| ID | Feature | Status | Extend |
|----|---------|--------|--------|
| F75 | Fibaro HC3 Smart Home Digital Twin | partial | `fibaro_twin` projects enrolled rooms/devices without secrets |
| F76 | Smart Home Integration Health | partial | `smarthome_integration_health` multi-vendor aggregator |
| F77 | Netatmo Heating Intelligence | partial | `netatmo_heating` official API, observation only |

## Safety invariants

- Unknown devices are never auto-enrolled for privileged operations.
- Randomized MACs must not merge unrelated identities.
- Upstream FDB sightings never prove direct physical attachment.
- Wireless / heating / lock changes require supported adapters, enrollment, and explicit authorization.
- Do not expose household device names or values to cloud AI providers.
- Do not assume disconnected optical WAN or undocumented vendor endpoints.
