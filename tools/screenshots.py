"""Render docs/example-report.html and take PNG screenshots with headless Edge.

Usage: python tools/screenshots.py [--edge PATH] [--profile DIR]

Writes docs/example-report.html (from the seeded demo capture) and
docs/report-light.png, docs/report-dark.png, docs/report-triage.png.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pcap_lite.analysis import analyze_bytes  # noqa: E402
from pcap_lite.generate import write_pcapng  # noqa: E402
from pcap_lite.report import render_html  # noqa: E402
from pcap_lite.scenarios import EVAL_CONFIG, build_demo  # noqa: E402

EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
SHOTS = [
    ("report-light.png", "?theme=light#overview", 1500),
    ("report-dark.png", "?theme=dark#overview", 1500),
    ("report-triage.png", "?theme=light#triage", 2000),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--edge", default=EDGE)
    ap.add_argument("--profile", help="Edge user-data-dir (default: a temporary folder)")
    args = ap.parse_args()

    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    a = analyze_bytes(write_pcapng(build_demo(7).records), EVAL_CONFIG, "demo.pcapng")
    page = docs / "example-report.html"
    page.write_text(render_html(a), encoding="utf-8", newline="\n")

    with tempfile.TemporaryDirectory() as tmp:
        profile = args.profile or tmp
        for name, suffix, height in SHOTS:
            out = docs / name
            cmd = [
                args.edge, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-prefers-reduced-motion",
                "--no-first-run", "--disable-extensions", f"--user-data-dir={profile}", f"--window-size=1280,{height}",
                "--virtual-time-budget=4000", f"--screenshot={out}", page.as_uri() + suffix,
            ]
            subprocess.run(cmd, check=True, timeout=120, capture_output=True)
            print(f"{out.name}: {out.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
