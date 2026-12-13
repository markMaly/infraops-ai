"""BUG-FR-056 gallery honesty helpers — no Playwright import."""
from __future__ import annotations


def assert_skeleton_honesty(html: str, where: str) -> None:
    """BUG-FR-056: skeleton capture must be skeleton chrome, not a login card."""
    lowered = (html or "").lower()
    if "sign in" in lowered and "session expired" in lowered:
        raise RuntimeError(f"{where}: BUG-FR-056 skeleton capture is login gate")
    if "skeleton-page" not in lowered and "skeleton-card" not in lowered:
        raise RuntimeError(f"{where}: BUG-FR-056 skeleton capture missing skeleton chrome")


_DEGRADED_TOKENS = (
    "degraded",
    "unavailable",
    "unknown",
    "unhealthy",
    "not ready",
    # PIC SK chrome (phone390 CI default locale).
    "neznám",
    "nedostup",
    "degrad",
    "nezdrav",
    "nie je pripraven",
)


def assert_degraded_honesty(text: str, where: str) -> None:
    """BUG-FR-056: degraded-health capture must show degraded/unavailable copy."""
    lowered = (text or "").lower()
    if "sign in" in lowered and "session expired" in lowered:
        raise RuntimeError(f"{where}: BUG-FR-056 degraded capture is login gate")
    honest = any(token in lowered for token in _DEGRADED_TOKENS)
    if not honest:
        raise RuntimeError(
            f"{where}: BUG-FR-056 degraded capture lacks degraded/unavailable copy"
        )


def assert_offline_static_shell(url: str, text: str, where: str) -> None:
    """BUG-FR-056: offline.png is the static /offline.html shell, not SPA independence."""
    if "offline" not in (url or "").lower():
        raise RuntimeError(f"{where}: BUG-FR-056 offline capture URL is not /offline.html")
    lowered = (text or "").lower()
    if "sign in" in lowered and "session expired" in lowered:
        raise RuntimeError(f"{where}: BUG-FR-056 offline capture is login gate")
