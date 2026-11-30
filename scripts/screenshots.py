#!/usr/bin/env python3
"""Regenerate README screenshots: Textual SVG export rendered to PNG with headless Chrome.

    python scripts/screenshots.py            # writes docs/images/*.svg and *.png
"""

from __future__ import annotations

import asyncio
import re
import shutil
import subprocess
from pathlib import Path

from llmd_pulse.offline.timeline import build_timeline
from llmd_pulse.tui.app import PulseApp
from llmd_pulse.tui.sources import OfflineSource

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "images"
SIZE = (190, 54)


async def shot(paths: list[Path], name: str, detector: str, keys: tuple[str, ...] = ()) -> Path:
    app = PulseApp(OfflineSource(build_timeline([str(p) for p in paths])))
    async with app.run_test(size=SIZE) as pilot:
        await pilot.pause()
        idx = next(i for i, inc in enumerate(app.rows) if inc.detector == detector)
        for _ in range(idx):
            await pilot.press("down")
        for k in keys:
            await pilot.press(k)
        await pilot.pause(0.5)
        svg = OUT / f"{name}.svg"
        app.save_screenshot(str(svg))
    return svg


def to_png(svg: Path) -> Path:
    chrome = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome:
        raise SystemExit("needs google-chrome/chromium to render PNGs")
    text = svg.read_text()
    m = re.search(r'viewBox="0 0 ([\d.]+) ([\d.]+)"', text)
    w, h = (int(float(m.group(1))), int(float(m.group(2)))) if m else (2400, 1400)
    html = svg.with_suffix(".html")
    html.write_text(f"<html><body style='margin:0;background:#1e1e1e'>{text}</body></html>")
    png = svg.with_suffix(".png")
    subprocess.run([chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--window-size={w},{h}",
                    "--force-device-scale-factor=1", f"--screenshot={png}", html.as_uri()],
                   check=True, capture_output=True)
    html.unlink()
    svg.unlink()
    return png


async def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    demo = [next((ROOT / "samples" / "demo-cluster").iterdir())]
    replay = sorted((ROOT / "samples" / "replay").iterdir())
    svgs = [
        await shot(demo, "pulse-gpu-incident", "gpu-scheduling"),
        await shot(replay, "pulse-replay-timeline", "gpu-scheduling", ("[",)),
    ]
    for s in svgs:
        print(to_png(s))


if __name__ == "__main__":
    asyncio.run(main())
