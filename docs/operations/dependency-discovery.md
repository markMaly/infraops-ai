# Dependency discovery operations

Discovery reads already collected evidence. It refuses `allow_network=True`.

Sources consumed during refresh:

- enrolled dependencies and redundant groups
- topology observations already stored by collectors
- Docker and service recovery enrollment
- local topology inventory, dependency memory, and monitoring target tables when those tables exist
- explicitly supplied MikroTik, Linux, QNAP, and smart-home observations

If a source is absent, the graph records the missing integration. It does not invent relationships. LLDP and CDP remain adjacency evidence.

Graph refresh runs from the resolver tick and reads local state only. It does not open new device sessions.
