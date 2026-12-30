"""Hermetic environment for mutation and execution-claim tests.

The claim policy requires a test deployment environment; restore the caller's
original deployment and staging settings after each test or context.
"""
from __future__ import annotations

import os
import unittest
from contextlib import contextmanager
from typing import Iterator


_HERMETIC_KEYS = ("INFRAOPS_DEPLOYMENT", "INFRAOPS_STAGING")


def install_hermetic_claim_env(test_case: unittest.TestCase) -> None:
    """Pin ``INFRAOPS_DEPLOYMENT=test`` for this test; restore ambient on cleanup."""
    previous = {key: os.environ.get(key) for key in _HERMETIC_KEYS}
    os.environ["INFRAOPS_DEPLOYMENT"] = "test"

    def _restore() -> None:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    test_case.addCleanup(_restore)


@contextmanager
def hermetic_claim_env() -> Iterator[None]:
    """Context manager variant for claim_execution call sites."""
    previous = {key: os.environ.get(key) for key in _HERMETIC_KEYS}
    os.environ["INFRAOPS_DEPLOYMENT"] = "test"
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
