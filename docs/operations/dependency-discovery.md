# Dependency discovery operations

Discovery reads already collected evidence. It refuses `allow_network=True`.

Sources consumed during refresh:

- enrolled dependencies and redundant groups
- topology observations already stored by collectors
- Docker and service recovery enrollment
- local topology inventory, dependency memory, and monitoring target tables when those tables exist
- stored MikroTik inventory and router health, QNAP storage, Linux watchdog services, and smart-home dependency rows when those tables exist
- Docker and service recovery enrollment from the process environment
- explicitly supplied MikroTik, Linux, QNAP, and smart-home observations when a stored row is absent

If a source is absent, the graph records the missing integration. It does not invent relationships. LLDP and CDP remain adjacency evidence.

Graph refresh runs from the resolver tick only when adaptive recovery is enabled for at least one site. Refresh reads local state only. It does not open new device sessions. A fresh unchanged snapshot is reused. Health is projected from existing NAS, MikroTik, WAN, and Fibaro monitoring tables when those tables are present. Absent sources remain listed as missing.
