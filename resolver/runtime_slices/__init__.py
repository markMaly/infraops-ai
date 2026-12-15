"""V2.39 M1 design stubs for runtime.py slices.

Each submodule is a thin bind() to ``resolver.runtime``. Copying tick bodies
here is forbidden (see tests/test_v239_runtime_decomposition.py).
"""
from __future__ import annotations

from resolver.architecture.runtime_decomposition import RUNTIME_SLICES, slice_ids

__all__ = ["RUNTIME_SLICES", "slice_ids"]
