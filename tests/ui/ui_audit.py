#!/usr/bin/env python3
"""UI audit: open every dashboard page and dialog in a real browser (demo mode), as admin and as a
viewer, and fail on any JavaScript error, console error or failed API request.

    FF_DEMO=1 FF_DB=/tmp/ff-ui.db FF_CONFIG=/nonexistent python -m backend.app.main &
    FF_CHROME=/usr/bin/google-chrome python tests/ui/ui_audit.py http://127.0.0.1:8080
"""
import os
import sys

from playwright.sync_api import sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
PAGES = ["overview", "devices", "people", "internet", "apps", "content", "schedules", "traffic", "alerts",
         "reports", "settings", "health"]
DIALOGS = [("devices", "#add-dev"), ("people", "#addp"), ("people", "#addg"), ("internet", "#newrule"),
           ("internet", "#emerg"), ("apps", "#newrule"), ("apps", "#newapp"), ("content", "#newrule"),
           ("content", "#newcat"), ("content", "#adddom"), ("schedules", "#add"), ("schedules", "#addh"),
           ("settings", "#adduser"), ("settings", "#totp-on"), ("internet", "[data-pause]"),
           ("overview", "[data-quick]")]
problems = []


def watch(page, who):
    page.on("pageerror", lambda e: problems.append(f"[{who}] JS error on {page.url}: {e}"))
    page.on("console", lambda m: m.type == "error" and problems.append(f"[{who}] console on {page.url}: {m.text}"))
    page.on("response", lambda r: "/api/" in r.url and r.status >= 500 and
            problems.append(f"[{who}] HTTP {r.status} {r.request.method} {r.url}"))


def login(page, user, pw):
    page.goto(f"{BASE}/login")
    page.fill("input[name=username]", user)
    page.fill("input[name=password]", pw)
    page.click("button")
    page.wait_for_timeout(1500)


def main():
    checked = 0
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("FF_CHROME") or None)
        ctx = b.new_context(viewport={"width": 1440, "height": 900})
        pg = ctx.new_page()
        watch(pg, "admin")
        login(pg, "admin", "Firewall")
        for name in PAGES:
            pg.goto(f"{BASE}/#/{name}")
            pg.wait_for_timeout(1200)
            if not pg.locator("main h1, #main h1").count():
                problems.append(f"[admin] page {name}: no heading rendered")
            checked += 1
        # device detail of every device
        pg.goto(f"{BASE}/#/devices")
        pg.wait_for_timeout(900)
        ids = pg.eval_on_selector_all("tr[data-id]", "els => els.map(e => e.dataset.id)")
        for i in ids:
            pg.goto(f"{BASE}/#/device/{i}")
            pg.wait_for_timeout(700)
            checked += 1
        for route, sel in DIALOGS:
            pg.goto(f"{BASE}/#/{route}")
            pg.reload()
            pg.wait_for_timeout(1000)
            if not pg.locator(sel).count():
                problems.append(f"[admin] {route}: control {sel} missing")
                continue
            pg.locator(sel).first.click()
            pg.wait_for_timeout(600)
            if not pg.locator("dialog[open]").count():
                problems.append(f"[admin] {route}: {sel} did not open a dialog")
            pg.keyboard.press("Escape")
            checked += 1
        # change the default password (required before any change), then create a viewer
        csrf = pg.evaluate("fetch('/api/auth/me').then(r => r.json()).then(j => j.csrf)")
        pg.evaluate("""c => fetch('/api/auth/password', {method: 'POST', headers: {'Content-Type': 'application/json',
            'X-CSRF-Token': c}, body: JSON.stringify({current: 'Firewall', new: 'Audit-Pass-2026!'})})""", csrf)
        pg.evaluate("""c => fetch('/api/users', {method: 'POST', headers: {'Content-Type': 'application/json',
            'X-CSRF-Token': c}, body: JSON.stringify({username: 'uiviewer', password: 'Viewer-Check-2026', role: 'viewer'})})""", csrf)
        v = b.new_context(viewport={"width": 1440, "height": 900}).new_page()
        watch(v, "viewer")
        login(v, "uiviewer", "Viewer-Check-2026")
        for name in PAGES:
            v.goto(f"{BASE}/#/{name}")
            v.wait_for_timeout(1000)
            for sel in ("#newrule", "#emerg", "#adduser", "#add-dev", "#adddom"):
                if v.locator(sel).count():
                    problems.append(f"[viewer] page {name}: admin control {sel} visible")
            checked += 1
        # mobile layout and status screen
        m = b.new_context(viewport={"width": 390, "height": 844}).new_page()
        watch(m, "mobile")
        login(m, "admin", "Audit-Pass-2026!")
        for name in PAGES:
            m.goto(f"{BASE}/#/{name}")
            m.wait_for_timeout(800)
            w = m.evaluate("document.documentElement.scrollWidth")
            if w > 400:
                problems.append(f"[mobile] page {name}: page is {w}px wide (horizontal scrolling)")
            checked += 1
        k = b.new_context(viewport={"width": 800, "height": 480}).new_page()
        watch(k, "kiosk")
        k.goto(f"{BASE}/kiosk")
        k.wait_for_timeout(2000)
        checked += 1
        b.close()
    print(f"UI audit: {checked} pages / dialogs checked, {len(problems)} problem(s)")
    for x in problems:
        print("  -", x)
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
