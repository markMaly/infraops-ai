"""Smart-home adapters — real RO collectors + test doubles (tests import in_memory)."""
from __future__ import annotations

from resolver.infrastructure.adapters.smarthome.fibaro_observe import (
    FibaroHealthObserveAdapter,
    seed_fibaro_health_sqlite,
)
from resolver.infrastructure.adapters.smarthome.zyxel_network_observe import (
    ZyxelNetworkObserveAdapter,
    seed_zyxel_wifi_sqlite,
)

__all__ = [
    "FibaroHealthObserveAdapter",
    "ZyxelNetworkObserveAdapter",
    "seed_fibaro_health_sqlite",
    "seed_zyxel_wifi_sqlite",
]
