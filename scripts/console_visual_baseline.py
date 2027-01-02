#!/usr/bin/env python3
"""Compare React console screenshots with committed visual baselines."""
from __future__ import annotations

import argparse
import struct
import zlib
from pathlib import Path

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - unit job has no Playwright
    sync_playwright = None

from scripts.ui_mock_server import start_mock_server

ROOT = Path(__file__).resolve().parents[1]
BASELINES = ROOT / "ui" / "visual-baselines"
ROUTES = (
    ("home-desktop", "/#home", 1440, 900, False),
    ("home-mobile", "/#home", 390, 844, True),
    ("incidents-desktop", "/#incidents", 1440, 900, False),
    ("settings-desktop", "/#settings", 1440, 900, False),
)


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def read_png_rgba(path: Path) -> tuple[int, int, bytes]:
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not_png")
    offset = 8
    width = height = 0
    raw = b""
    while offset < len(data):
        length = struct.unpack(">I", data[offset:offset + 4])[0]
        kind = data[offset + 4:offset + 8]
        chunk = data[offset + 8:offset + 8 + length]
        offset += 12 + length
        if kind == b"IHDR":
            width, height, depth, color, *_rest = struct.unpack(">IIBBBBB", chunk)
            if depth != 8 or color not in (2, 6):
                raise ValueError("unsupported_png")
        elif kind == b"IDAT":
            raw += chunk
        elif kind == b"IEND":
            break
    inflated = zlib.decompress(raw)
    channels = 4 if color == 6 else 3
    stride = width * channels
    rows = []
    cursor = 0
    previous = bytearray(stride)
    for _ in range(height):
        filter_type = inflated[cursor]
        cursor += 1
        row = bytearray(inflated[cursor:cursor + stride])
        cursor += stride
        for index in range(stride):
            left = row[index - channels] if index >= channels else 0
            up = previous[index]
            up_left = previous[index - channels] if index >= channels else 0
            if filter_type == 1:
                row[index] = (row[index] + left) & 255
            elif filter_type == 2:
                row[index] = (row[index] + up) & 255
            elif filter_type == 3:
                row[index] = (row[index] + ((left + up) // 2)) & 255
            elif filter_type == 4:
                row[index] = (row[index] + _paeth(left, up, up_left)) & 255
            elif filter_type != 0:
                raise ValueError("unsupported_filter")
        previous = row
        if channels == 3:
            rgba = bytearray()
            for index in range(0, stride, 3):
                rgba.extend((row[index], row[index + 1], row[index + 2], 255))
            rows.append(bytes(rgba))
        else:
            rows.append(bytes(row))
    return width, height, b"".join(rows)


def diff_ratio(left: Path, right: Path) -> float:
    width_a, height_a, pixels_a = read_png_rgba(left)
    width_b, height_b, pixels_b = read_png_rgba(right)
    if (width_a, height_a) != (width_b, height_b):
        return 1.0
    changed = 0
    total = width_a * height_a
    for index in range(0, len(pixels_a), 4):
        if pixels_a[index:index + 3] != pixels_b[index:index + 3]:
            changed += 1
    return changed / total if total else 1.0


def capture(directory: Path) -> None:
    if sync_playwright is None:
        raise RuntimeError("playwright_missing")
    directory.mkdir(parents=True, exist_ok=True)
    server, base = start_mock_server()
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, args=["--no-sandbox"])
            for name, route, width, height, mobile in ROUTES:
                page = browser.new_page(viewport={"width": width, "height": height}, is_mobile=mobile, has_touch=mobile)
                page.goto(base + route, wait_until="networkidle")
                page.wait_for_selector("#main, #login-gate")
                page.wait_for_timeout(400)
                page.screenshot(path=str(directory / f"{name}.png"), full_page=False)
                page.close()
            browser.close()
    finally:
        server.shutdown()
        server.server_close()


def compare(actual: Path, allowed: float = 0.02) -> list[str]:
    failures = []
    for name, *_rest in ROUTES:
        baseline = BASELINES / f"{name}.png"
        shot = actual / f"{name}.png"
        if not baseline.is_file() or not shot.is_file():
            failures.append(f"missing:{name}")
            continue
        ratio = diff_ratio(baseline, shot)
        if ratio > allowed:
            failures.append(f"diff:{name}:{ratio:.4f}")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-baselines", action="store_true")
    parser.add_argument("--out", default=str(ROOT / "artifacts" / "console-visual"))
    args = parser.parse_args()
    out = Path(args.out)
    capture(BASELINES if args.write_baselines else out)
    if args.write_baselines:
        print(BASELINES)
        return 0
    failures = compare(out)
    print({"failures": failures, "production_go": False})
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
