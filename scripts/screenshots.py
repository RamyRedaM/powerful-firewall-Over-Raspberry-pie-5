#!/usr/bin/env python3
"""Regenerate the README screenshots from demo mode.

    pip install playwright && python -m playwright install chromium
    FF_DEMO=1 FF_DB=/tmp/ff-demo.db python -m backend.app.main &   # from the repo root
    python scripts/screenshots.py http://127.0.0.1:8080 docs/images
"""
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else "docs/images")
OUT.mkdir(parents=True, exist_ok=True)

PAGES = [
    ("02-overview", "#/overview", 1500),
    ("03-devices", "#/devices", 900),
    ("05-internet-access", "#/internet", 1000),
    ("06-app-control", "#/apps", 1000),
    ("07-content-filtering", "#/content", 1000),
    ("08-schedules", "#/schedules", 1000),
    ("09-traffic", "#/traffic", 4000),
    ("10-alerts", "#/alerts", 900),
    ("11-reports", "#/reports", 1000),
    ("12-settings", "#/settings", 1000),
    ("13-system-health", "#/health", 1000),
    ("14-people-groups", "#/people", 1000),
]


def main():
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
        pg = ctx.new_page()
        pg.goto(f"{BASE}/login")
        pg.wait_for_timeout(500)
        pg.screenshot(path=str(OUT / "01-login.png"))
        pg.fill("input[name=username]", "admin")
        pg.fill("input[name=password]", "Firewall")
        pg.click("button")
        pg.wait_for_url("**/#/settings")
        pg.wait_for_timeout(2500)
        for name, route, wait in PAGES:
            pg.goto(f"{BASE}/{route}")
            pg.wait_for_timeout(wait)
            pg.screenshot(path=str(OUT / f"{name}.png"), full_page=True)
        # device detail: first child device
        pg.goto(f"{BASE}/#/devices")
        pg.wait_for_timeout(800)
        pg.locator("tr[data-id]", has_text="Omar's tablet").first.click()
        pg.wait_for_timeout(1400)
        pg.click("#verify")
        pg.wait_for_timeout(800)
        pg.screenshot(path=str(OUT / "04-device-detail.png"), full_page=True)
        # rule editor dialog
        pg.goto(f"{BASE}/#/apps")
        pg.wait_for_timeout(900)
        pg.click("#newrule")
        pg.wait_for_timeout(800)
        pg.screenshot(path=str(OUT / "15-rule-editor.png"))
        pg.keyboard.press("Escape")
        # pause dialog
        pg.goto(f"{BASE}/#/internet")
        pg.wait_for_timeout(900)
        pg.locator("[data-pause]").first.click()
        pg.wait_for_timeout(500)
        pg.screenshot(path=str(OUT / "16-pause-dialog.png"))
        # mobile
        m = b.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2)
        m.add_cookies(ctx.cookies())
        mp = m.new_page()
        mp.goto(f"{BASE}/#/overview")
        mp.wait_for_timeout(1800)
        mp.screenshot(path=str(OUT / "17-mobile-overview.png"))
        # kiosk screens (served to the Pi itself; screenshots run on localhost)
        for w, h in ((1024, 600), (800, 480)):
            k = b.new_context(viewport={"width": w, "height": h})
            kp = k.new_page()
            kp.goto(f"{BASE}/kiosk")
            kp.wait_for_timeout(2500)
            kp.screenshot(path=str(OUT / f"18-kiosk-{w}x{h}.png"))
        b.close()
    print("screenshots written to", OUT)


if __name__ == "__main__":
    main()
