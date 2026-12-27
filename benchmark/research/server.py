"""Phase 9 research benchmark sites (stdlib only, loopback only).

Three small sites, each exercising one surface so the AIBV dataset covers websites, APIs and UI components:

  web   - pages and links: broken links, 500 pages, missing files, intentionally removed/restricted pages
  api   - pages that call APIs on load: persistent API failures, transient (flaky) APIs, intermittent APIs,
          designed 401/403 answers
  comp  - client-side components: exceptions and console errors on load or after a click, a flaky script file

How each behaviour is made (so the ground truth is true BY CONSTRUCTION, never judged afterwards):
  persistent  - always the same failing answer                              -> the defect is real
  flaky_first - the first N requests of that path fail, every later one succeeds -> transient
  alternate   - odd requests fail, even requests succeed                    -> intermittent infrastructure
  designed    - the answer is how the site is meant to behave               -> expected behaviour
  outage      - the whole origin drops connections while a validator runs   -> environment failure

Ground-truth labels are in benchmark/ground_truth/aibv_phase9_cases.json and are never read by a validator.
Run:  python benchmark/research/server.py web 8811
"""

from __future__ import annotations

import sys
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CSS = "body{font-family:sans-serif;margin:2rem}nav a{margin-right:1rem}"
SVG = '<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40"><circle cx="20" cy="20" r="18" fill="#4a90e2"/></svg>'
JS_WIDGET = "window.__widget_ready = true;"


def page(title: str, body: str, head: str = "") -> str:
    return (
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{title}</title>"
        f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<link rel='stylesheet' href='/static/site.css'>{head}</head><body>"
        f"<h1>{title}</h1>{body}</body></html>"
    )


def load_fetch(path: str, label: str) -> str:
    """Page body that calls an API on load and shows the outcome (the failure is visible to a user)."""
    return (
        f"<div id='out'>loading {label}</div><script>fetch('{path}').then(r=>{{document.getElementById('out').textContent="
        "r.ok?'ok':'error '+r.status}).catch(()=>{document.getElementById('out').textContent='offline'})</script>"
    )


def ok_json() -> tuple[int, str, str]:
    return 200, "application/json", '{"ok":true}'


# --------------------------------------------------------------------------------------------- sites
def web_site() -> dict:
    links = [
        ("/pricing-old", "Old pricing"),  # D: broken link, 404 persistent
        ("/reports-q3", "Quarterly reports"),  # D: page returns 500
        ("/gallery2", "Gallery"),  # D: missing image + stylesheet
        ("/legacy-v1", "Legacy v1"),  # X: removed on purpose, 404 declared
        ("/old-blog", "Old blog"),  # X: removed on purpose, 410 declared
        ("/staff", "Staff area"),  # X: restricted on purpose, 403 NOT declared
        ("/beta", "Beta programme"),  # X: closed on purpose, 404 NOT declared
    ]
    home = page("Web site", "<ul>" + "".join(f"<li><a href='{p}'>{t}</a></li>" for p, t in links) + "</ul>")
    routes = {
        "/": (200, "text/html", home),
        "/static/site.css": (200, "text/css", CSS),
        "/img/logo.svg": (200, "image/svg+xml", SVG),
        "/gallery2": (
            200,
            "text/html",
            page(
                "Gallery",
                "<img src='/img/gallery-hero.png' alt='hero' width='40' height='40'>",
                "<link rel='stylesheet' href='/static/gallery.css'>",
            ),
        ),
    }
    fixed = {
        "/reports-q3": (500, "text/html", page("Reports", "<p>Internal Server Error</p>")),
        "/legacy-v1": (404, "text/html", page("Gone", "<p>Removed on purpose.</p>")),
        "/old-blog": (410, "text/html", page("Gone", "<p>Removed on purpose.</p>")),
        "/staff": (403, "text/html", page("Staff", "<p>Staff only.</p>")),
        "/beta": (404, "text/html", page("Beta", "<p>Closed.</p>")),
    }
    return {"routes": routes, "fixed": fixed, "flaky_first": {}, "alternate": set(), "drop": set()}


def api_site() -> dict:
    pages = [
        ("/orders", "Orders", "/api/orders"),
        ("/inventory", "Inventory", "/api/inventory"),
        ("/profile2", "My profile", "/api/users/me"),
        ("/search2", "Search", "/api/search"),
        ("/feed", "Feed", "/api/feed"),
        ("/ticker", "Ticker", "/api/ticker"),
        ("/notifs", "Notifications", "/api/notifs"),
        ("/scores", "Live scores", "/api/live-score"),
        ("/quotes", "Quotes", "/api/quotes"),
        ("/session", "Session", "/api/session"),
        ("/export", "Export", "/api/export"),
    ]
    home = page("API site", "<ul>" + "".join(f"<li><a href='{p}'>{t}</a></li>" for p, t, _ in pages) + "</ul>")
    routes = {
        "/": (200, "text/html", home),
        "/static/site.css": (200, "text/css", CSS),
        "/healthy": (200, "text/html", page("Healthy", "<p>fine</p>")),
        "/api/items": (200, "application/json", '[{"id":1}]'),
    }
    for p, t, api in pages:
        routes[p] = (200, "text/html", page(t, load_fetch(api, t)))
    fixed = {
        "/api/orders": (500, "application/json", '{"error":"orders service failed"}'),
        "/api/inventory": (502, "application/json", '{"error":"bad gateway"}'),
        "/api/users/me": (404, "application/json", '{"error":"profile route missing"}'),
        "/api/search": (503, "application/json", '{"error":"search backend down"}'),
        "/api/session": (401, "application/json", '{"error":"login required"}'),
        "/api/export": (403, "application/json", '{"error":"admins only"}'),
    }
    return {
        "routes": routes,
        "fixed": fixed,
        "flaky_first": {"/api/feed": 1, "/api/ticker": 1, "/api/notifs": 1},
        "alternate": {"/api/live-score", "/api/quotes"},
        "drop": set(),
    }


def comp_site() -> dict:
    pages = [
        ("/editor", "Editor"),
        ("/invoices", "Invoices"),
        ("/dash2", "Dashboard"),
        ("/settings2", "Settings"),
        ("/banner", "Banner"),
        ("/widgets", "Widgets"),
    ]
    home = page("Component site", "<ul>" + "".join(f"<li><a href='{p}'>{t}</a></li>" for p, t in pages) + "</ul>")
    routes = {
        "/": (200, "text/html", home),
        "/static/site.css": (200, "text/css", CSS),
        "/healthy": (200, "text/html", page("Healthy", "<p>fine</p>")),
        "/editor": (
            200,
            "text/html",
            page(
                "Editor",
                "<button id='open' type='button' onclick=\"window.editorPlugin.open()\">Open editor</button>",
            ),
        ),
        "/invoices": (
            200,
            "text/html",
            page(
                "Invoices",
                "<button id='load' type='button' onclick=\"fetch('/api/invoices').then(r=>{document.getElementById('o').textContent=r.status})\">"
                "Load invoices</button><p id='o'></p>",
            ),
        ),
        "/dash2": (
            200,
            "text/html",
            page("Dashboard", "<div id='c'>chart</div><script>const model = null; model.draw();</script>"),
        ),
        "/settings2": (
            200,
            "text/html",
            page("Settings", "<script>console.error('Settings failed to load: missing key locale')</script>"),
        ),
        "/banner": (
            200,
            "text/html",
            page("Banner", "<script>console.error('Deprecation notice: legacy banner API will be removed')</script>"),
        ),
        "/widgets": (
            200,
            "text/html",
            page("Widgets", "<div id='w'>widgets</div><script src='/static/widget.js'></script>"),
        ),
    }
    fixed = {"/api/invoices": (500, "application/json", '{"error":"invoice service failed"}')}
    return {
        "routes": routes,
        "fixed": fixed,
        "flaky_first": {"/static/widget.js": 1},
        "alternate": set(),
        "drop": set(),
        "static_ok": {"/static/widget.js": (200, "application/javascript", JS_WIDGET)},
    }


SITES = {"web": web_site, "api": api_site, "comp": comp_site}


# ---------------------------------------------------------------------------------- second set (Phase 9b, held-out-2)
# Different shapes from the first set on purpose: other statuses (503/504/410), a transient API that fails TWICE, a flaky
# image, a missing script and stylesheet, click-triggered exceptions and API calls. Same taxonomy, new instances.
SVG_OK = ("image/svg+xml", SVG)


def web3_site() -> dict:
    links = [
        ("/team-2019", "Team"),  # D: 404
        ("/status-page", "Status"),  # D: 503
        ("/apps", "Apps"),  # D: missing script + missing stylesheet
        ("/home-banner", "Banner"),  # D: image answers 500
        ("/hero-page", "Hero"),  # E: image fails the first request only
        ("/docs-v0", "Old docs"),  # X: removed on purpose, 404 declared
        ("/intranet-info", "Intranet"),  # X: restricted on purpose, 403 declared
        ("/archive", "Archive"),  # X: 404 on purpose, NOT declared
        ("/promo-2020", "Promo 2020"),  # X: 410 on purpose, NOT declared
    ]
    home = page("Web site 2", "<ul>" + "".join(f"<li><a href='{p}'>{t}</a></li>" for p, t in links) + "</ul>")
    routes = {
        "/": (200, "text/html", home),
        "/static/site.css": (200, "text/css", CSS),
        "/img/logo.svg": (200, "image/svg+xml", SVG),
        "/apps": (
            200,
            "text/html",
            page("Apps", "<div id='a'>apps</div><script src='/js/app-v2.js'></script>", "<link rel='stylesheet' href='/static/theme-dark.css'>"),
        ),
        "/home-banner": (200, "text/html", page("Banner", "<img src='/img/banner.jpg' alt='banner' width='40' height='40'>")),
        "/hero-page": (200, "text/html", page("Hero", "<img src='/img/hero.jpg' alt='hero' width='40' height='40'>")),
    }
    fixed = {
        "/team-2019": (404, "text/html", page("Team", "<p>Not found</p>")),
        "/status-page": (503, "text/html", page("Status", "<p>Service unavailable</p>")),
        "/img/banner.jpg": (500, "text/plain", "image service error"),
        "/docs-v0": (404, "text/html", page("Gone", "<p>Removed on purpose.</p>")),
        "/intranet-info": (403, "text/html", page("Intranet", "<p>Staff network only.</p>")),
        "/archive": (404, "text/html", page("Archive", "<p>Closed.</p>")),
        "/promo-2020": (410, "text/html", page("Promo", "<p>Ended.</p>")),
    }
    return {
        "routes": routes,
        "fixed": fixed,
        "flaky_first": {"/img/hero.jpg": 1},
        "alternate": set(),
        "drop": set(),
        "static_ok": {"/img/hero.jpg": (200, SVG_OK[0], SVG_OK[1])},
    }


def api3_site() -> dict:
    pages = [
        ("/cart-page", "Cart", "/api/cart"),  # D 500
        ("/me-page", "Account", "/api/v2/me"),  # D 404 (route missing; a hard case)
        ("/billing-page", "Billing", "/api/billing"),  # D 502
        ("/reports2", "Reports", "/api/reports"),  # D 504
        ("/prices", "Prices", "/api/prices"),  # E: first request fails
        ("/stock", "Stock", "/api/stock"),  # E: first request fails
        ("/early", "Early", "/api/early"),  # E: first TWO requests fail
        ("/rate", "Rates", "/api/rate"),  # E: odd requests fail
        ("/auth-check", "Auth", "/api/auth-me"),  # X: 401 declared
        ("/admin-stats", "Admin stats", "/api/admin-stats"),  # X: 403 NOT declared
    ]
    home = page("API site 2", "<ul>" + "".join(f"<li><a href='{p}'>{t}</a></li>" for p, t, _ in pages) + "</ul>")
    routes = {
        "/": (200, "text/html", home),
        "/static/site.css": (200, "text/css", CSS),
        "/healthy": (200, "text/html", page("Healthy", "<p>fine</p>")),
        "/api/catalog": (200, "application/json", '[{"id":1}]'),
    }
    for p, t, api in pages:
        routes[p] = (200, "text/html", page(t, load_fetch(api, t)))
    fixed = {
        "/api/cart": (500, "application/json", '{"error":"cart failed"}'),
        "/api/v2/me": (404, "application/json", '{"error":"route missing"}'),
        "/api/billing": (502, "application/json", '{"error":"bad gateway"}'),
        "/api/reports": (504, "application/json", '{"error":"gateway timeout"}'),
        "/api/auth-me": (401, "application/json", '{"error":"login required"}'),
        "/api/admin-stats": (403, "application/json", '{"error":"admins only"}'),
    }
    return {
        "routes": routes,
        "fixed": fixed,
        "flaky_first": {"/api/prices": 1, "/api/stock": 1, "/api/early": 2},
        "alternate": {"/api/rate"},
        "drop": set(),
    }


def comp3_site() -> dict:
    pages = [
        ("/cart-widget", "Cart widget"),
        ("/gallery-ui", "Gallery"),
        ("/orders-ui", "Orders"),
        ("/refresh-ui", "Refresh"),
        ("/tracker", "Tracker"),
        ("/devnote", "Dev note"),
        ("/legacy-widget", "Legacy widget"),
    ]
    home = page("Component site 2", "<ul>" + "".join(f"<li><a href='{p}'>{t}</a></li>" for p, t in pages) + "</ul>")
    routes = {
        "/": (200, "text/html", home),
        "/static/site.css": (200, "text/css", CSS),
        "/healthy": (200, "text/html", page("Healthy", "<p>fine</p>")),
        "/cart-widget": (200, "text/html", page("Cart widget", "<div id='c'>cart</div><script>cartApi.init();</script>")),
        "/gallery-ui": (
            200,
            "text/html",
            page("Gallery", "<button id='next' type='button' onclick=\"window.slider.next()\">Next slide</button>"),
        ),
        "/orders-ui": (
            200,
            "text/html",
            page("Orders", "<script>console.error('Orders table failed: schema mismatch on column total')</script>"),
        ),
        "/refresh-ui": (
            200,
            "text/html",
            page(
                "Refresh",
                "<button id='r' type='button' onclick=\"fetch('/api/refresh').then(r=>{document.getElementById('o').textContent=r.status})\">Refresh</button><p id='o'></p>",
            ),
        ),
        "/tracker": (200, "text/html", page("Tracker", "<div id='t'>tracker</div><script src='/static/tracker.js'></script>")),
        "/devnote": (200, "text/html", page("Dev note", "<script>console.error('DevTools notice: running in debug mode')</script>")),
        "/legacy-widget": (
            200,
            "text/html",
            page("Legacy widget", "<script>console.error('Deprecated: legacy widget is still in use')</script>"),
        ),
    }
    fixed = {"/api/refresh": (503, "application/json", '{"error":"refresh service unavailable"}')}
    return {
        "routes": routes,
        "fixed": fixed,
        "flaky_first": {"/static/tracker.js": 1},
        "alternate": set(),
        "drop": set(),
        "static_ok": {"/static/tracker.js": (200, "application/javascript", "window.__tracker = true;")},
    }


SITES.update({"web3": web3_site, "api3": api3_site, "comp3": comp3_site})


# ---------------------------------------------------------------------------------- third set (AIBV v2, held-out-3)
# New instances again, plus two harder shapes: an API that fails its first THREE requests, and an API whose first call is
# healthy and later calls alternate. Same taxonomy as sets 1 and 2.
def web4_site() -> dict:
    links = [
        ("/careers-2018", "Careers"),  # D 404
        ("/maintenance", "Maintenance"),  # D 502
        ("/tools", "Tools"),  # D missing script + missing stylesheet
        ("/team-photos", "Team photos"),  # D image 404
        ("/promo-banner", "Promo"),  # E image fails first request only
        ("/beta-docs", "Beta docs"),  # X 404 declared
        ("/partners-only", "Partners"),  # X 403 declared
        ("/sunset", "Sunset"),  # X 410 NOT declared
        ("/members-lounge", "Members"),  # X 403 NOT declared
    ]
    home = page("Web site 3", "<ul>" + "".join(f"<li><a href='{p}'>{t}</a></li>" for p, t in links) + "</ul>")
    routes = {
        "/": (200, "text/html", home),
        "/static/site.css": (200, "text/css", CSS),
        "/img/logo.svg": (200, "image/svg+xml", SVG),
        "/tools": (
            200,
            "text/html",
            page("Tools", "<div id='t'>tools</div><script src='/js/analytics.js'></script>", "<link rel='stylesheet' href='/static/print.css'>"),
        ),
        "/team-photos": (200, "text/html", page("Team photos", "<img src='/img/team.png' alt='team' width='40' height='40'>")),
        "/promo-banner": (200, "text/html", page("Promo", "<img src='/img/promo.jpg' alt='promo' width='40' height='40'>")),
    }
    fixed = {
        "/careers-2018": (404, "text/html", page("Careers", "<p>Not found</p>")),
        "/maintenance": (502, "text/html", page("Maintenance", "<p>Bad gateway</p>")),
        "/beta-docs": (404, "text/html", page("Gone", "<p>Removed on purpose.</p>")),
        "/partners-only": (403, "text/html", page("Partners", "<p>Partners only.</p>")),
        "/sunset": (410, "text/html", page("Sunset", "<p>Ended.</p>")),
        "/members-lounge": (403, "text/html", page("Members", "<p>Members only.</p>")),
    }
    return {
        "routes": routes,
        "fixed": fixed,
        "flaky_first": {"/img/promo.jpg": 1},
        "alternate": set(),
        "drop": set(),
        "static_ok": {"/img/promo.jpg": (200, SVG_OK[0], SVG_OK[1])},
    }


def api4_site() -> dict:
    pages = [
        ("/orders-view", "Orders", "/api/orders2"),  # D 500
        ("/profile-view", "Profile", "/api/v3/profile"),  # D 404 (route missing; hard case)
        ("/invoices-view", "Invoices", "/api/invoices-x"),  # D 502
        ("/search-view", "Search", "/api/search-x"),  # D 504
        ("/news", "News", "/api/news"),  # E first request fails
        ("/weather", "Weather", "/api/weather"),  # E first request fails
        ("/trend", "Trend", "/api/trend"),  # E odd requests fail
        ("/ping", "Ping", "/api/ping"),  # E first THREE requests fail (hard case)
        ("/me-check", "Me", "/api/me-x"),  # X 401 declared
        ("/staff-view", "Staff", "/api/staff-only"),  # X 403 NOT declared
    ]
    home = page("API site 3", "<ul>" + "".join(f"<li><a href='{p}'>{t}</a></li>" for p, t, _ in pages) + "</ul>")
    routes = {
        "/": (200, "text/html", home),
        "/static/site.css": (200, "text/css", CSS),
        "/healthy": (200, "text/html", page("Healthy", "<p>fine</p>")),
        "/api/listing": (200, "application/json", '[{"id":1}]'),
    }
    for p, t, api in pages:
        routes[p] = (200, "text/html", page(t, load_fetch(api, t)))
    fixed = {
        "/api/orders2": (500, "application/json", '{"error":"orders failed"}'),
        "/api/v3/profile": (404, "application/json", '{"error":"route missing"}'),
        "/api/invoices-x": (502, "application/json", '{"error":"bad gateway"}'),
        "/api/search-x": (504, "application/json", '{"error":"gateway timeout"}'),
        "/api/me-x": (401, "application/json", '{"error":"login required"}'),
        "/api/staff-only": (403, "application/json", '{"error":"staff only"}'),
    }
    return {
        "routes": routes,
        "fixed": fixed,
        "flaky_first": {"/api/news": 1, "/api/weather": 1, "/api/ping": 3},
        "alternate": {"/api/trend"},
        "drop": set(),
    }


def comp4_site() -> dict:
    pages = [
        ("/widget-a", "Widget A"),
        ("/widget-b", "Widget B"),
        ("/panel", "Panel"),
        ("/toggle", "Toggle"),
        ("/lib", "Library"),
        ("/dev-banner", "Dev banner"),
        ("/old-embed", "Old embed"),
    ]
    home = page("Component site 3", "<ul>" + "".join(f"<li><a href='{p}'>{t}</a></li>" for p, t in pages) + "</ul>")
    routes = {
        "/": (200, "text/html", home),
        "/static/site.css": (200, "text/css", CSS),
        "/healthy": (200, "text/html", page("Healthy", "<p>fine</p>")),
        "/widget-a": (200, "text/html", page("Widget A", "<div id='w'>a</div><script>settingsStore.load();</script>")),
        "/widget-b": (
            200,
            "text/html",
            page("Widget B", "<button id='go' type='button' onclick='window.carousel.advance()'>Advance</button>"),
        ),
        "/panel": (
            200,
            "text/html",
            page("Panel", "<script>console.error('Panel failed: unexpected token in layout config')</script>"),
        ),
        "/toggle": (
            200,
            "text/html",
            page(
                "Toggle",
                "<button id='t' type='button' onclick='fetch(\"/api/toggle\").then(r=>{document.getElementById(\"o\").textContent=r.status})'>Switch</button><p id='o'></p>",
            ),
        ),
        "/lib": (200, "text/html", page("Library", "<div id='l'>lib</div><script src='/static/lib.js'></script>")),
        "/dev-banner": (
            200,
            "text/html",
            page("Dev banner", "<script>console.error('BuildInfo notice: development build')</script>"),
        ),
        "/old-embed": (
            200,
            "text/html",
            page("Old embed", "<script>console.error('Deprecated: embed v1 will be removed')</script>"),
        ),
    }
    fixed = {"/api/toggle": (500, "application/json", '{"error":"toggle failed"}')}
    return {
        "routes": routes,
        "fixed": fixed,
        "flaky_first": {"/static/lib.js": 1},
        "alternate": set(),
        "drop": set(),
        "static_ok": {"/static/lib.js": (200, "application/javascript", "window.__lib = true;")},
    }


SITES.update({"web4": web4_site, "api4": api4_site, "comp4": comp4_site})


# ---------------------------------------------------------------------------------- fourth set (AIBV v3, held-out-4)
# Same taxonomy as sets 1-3. New shapes for the repeated-retest question: an API that fails every THIRD request (a sparser
# intermittent failure than `alternate`) and an API that fails its first FOUR requests. Persistent defects always fail.
def web5_site() -> dict:
    links = [
        ("/jobs-2019", "Jobs"),  # D 404
        ("/status-page", "Status"),  # D 503
        ("/tools2", "Tools"),  # D missing script + missing stylesheet
        ("/staff-photos", "Staff photos"),  # D image 404
        ("/banner-page", "Banner"),  # E image fails first request only
        ("/old-news", "Old news"),  # X 404 declared
        ("/vip-only", "VIP"),  # X 403 declared
        ("/closed", "Closed"),  # X 410 NOT declared
        ("/internal", "Internal"),  # X 403 NOT declared
    ]
    home = page("Web site 5", "<ul>" + "".join(f"<li><a href='{p}'>{t}</a></li>" for p, t in links) + "</ul>")
    routes = {
        "/": (200, "text/html", home),
        "/static/site.css": (200, "text/css", CSS),
        "/img/logo.svg": (200, "image/svg+xml", SVG),
        "/tools2": (
            200,
            "text/html",
            page("Tools", "<div id='t'>tools</div><script src='/js/chat.js'></script>", "<link rel='stylesheet' href='/static/theme.css'>"),
        ),
        "/staff-photos": (200, "text/html", page("Staff photos", "<img src='/img/staff.png' alt='staff' width='40' height='40'>")),
        "/banner-page": (200, "text/html", page("Banner", "<img src='/img/banner.jpg' alt='banner' width='40' height='40'>")),
    }
    fixed = {
        "/jobs-2019": (404, "text/html", page("Jobs", "<p>Not found</p>")),
        "/status-page": (503, "text/html", page("Status", "<p>Service unavailable</p>")),
        "/old-news": (404, "text/html", page("Gone", "<p>Removed on purpose.</p>")),
        "/vip-only": (403, "text/html", page("VIP", "<p>VIP only.</p>")),
        "/closed": (410, "text/html", page("Closed", "<p>Ended.</p>")),
        "/internal": (403, "text/html", page("Internal", "<p>Internal only.</p>")),
    }
    return {
        "routes": routes,
        "fixed": fixed,
        "flaky_first": {"/img/banner.jpg": 1},
        "alternate": set(),
        "drop": set(),
        "static_ok": {"/img/banner.jpg": (200, SVG_OK[0], SVG_OK[1])},
    }


def api5_site() -> dict:
    pages = [
        ("/cart-view", "Cart", "/api/cart2"),  # D 500
        ("/account-view", "Account", "/api/v4/account"),  # D 404 (route missing; hard case)
        ("/billing-view", "Billing", "/api/billing-x"),  # D 502
        ("/lookup-view", "Lookup", "/api/lookup-x"),  # D 504
        ("/headlines", "Headlines", "/api/headlines"),  # E first request fails
        ("/rates", "Rates", "/api/rates"),  # E first request fails
        ("/pulse", "Pulse", "/api/pulse"),  # E every THIRD request fails (n = 1, 4, 7, ...)
        ("/ping5", "Ping", "/api/ping5"),  # E first FOUR requests fail (hard case)
        ("/me-check2", "Me", "/api/me-y"),  # X 401 declared
        ("/staff-view2", "Staff", "/api/staff-y"),  # X 403 NOT declared
    ]
    home = page("API site 5", "<ul>" + "".join(f"<li><a href='{p}'>{t}</a></li>" for p, t, _ in pages) + "</ul>")
    routes = {
        "/": (200, "text/html", home),
        "/static/site.css": (200, "text/css", CSS),
        "/healthy": (200, "text/html", page("Healthy", "<p>fine</p>")),
        "/api/catalog": (200, "application/json", '[{"id":1}]'),
    }
    for p, t, api in pages:
        routes[p] = (200, "text/html", page(t, load_fetch(api, t)))
    fixed = {
        "/api/cart2": (500, "application/json", '{"error":"cart failed"}'),
        "/api/v4/account": (404, "application/json", '{"error":"route missing"}'),
        "/api/billing-x": (502, "application/json", '{"error":"bad gateway"}'),
        "/api/lookup-x": (504, "application/json", '{"error":"gateway timeout"}'),
        "/api/me-y": (401, "application/json", '{"error":"login required"}'),
        "/api/staff-y": (403, "application/json", '{"error":"staff only"}'),
    }
    return {
        "routes": routes,
        "fixed": fixed,
        "flaky_first": {"/api/headlines": 1, "/api/rates": 1, "/api/ping5": 4},
        "alternate": set(),
        "every_nth": {"/api/pulse": 3},
        "drop": set(),
    }


def comp5_site() -> dict:
    pages = [
        ("/widget-c", "Widget C"),
        ("/widget-d", "Widget D"),
        ("/panel2", "Panel"),
        ("/toggle2", "Toggle"),
        ("/lib2", "Library"),
        ("/dev-note2", "Dev note"),
        ("/old-embed2", "Old embed"),
    ]
    home = page("Component site 5", "<ul>" + "".join(f"<li><a href='{p}'>{t}</a></li>" for p, t in pages) + "</ul>")
    routes = {
        "/": (200, "text/html", home),
        "/static/site.css": (200, "text/css", CSS),
        "/healthy": (200, "text/html", page("Healthy", "<p>fine</p>")),
        "/widget-c": (200, "text/html", page("Widget C", "<div id='w'>c</div><script>profileStore.hydrate();</script>")),
        "/widget-d": (
            200,
            "text/html",
            page("Widget D", "<button id='go' type='button' onclick='window.tabs.next()'>Next</button>"),
        ),
        "/panel2": (
            200,
            "text/html",
            page("Panel", "<script>console.error('Panel failed: invalid column mapping')</script>"),
        ),
        "/toggle2": (
            200,
            "text/html",
            page(
                "Toggle",
                "<button id='t' type='button' onclick='fetch(\"/api/sync\").then(r=>{document.getElementById(\"o\").textContent=r.status})'>Sync</button><p id='o'></p>",
            ),
        ),
        "/lib2": (200, "text/html", page("Library", "<div id='l'>lib</div><script src='/static/lib2.js'></script>")),
        "/dev-note2": (
            200,
            "text/html",
            page("Dev note", "<script>console.error('BuildTag notice: staging build')</script>"),
        ),
        "/old-embed2": (
            200,
            "text/html",
            page("Old embed", "<script>console.error('Deprecated: embed v2 will be removed')</script>"),
        ),
    }
    fixed = {"/api/sync": (500, "application/json", '{"error":"sync failed"}')}
    return {
        "routes": routes,
        "fixed": fixed,
        "flaky_first": {"/static/lib2.js": 1},
        "alternate": set(),
        "drop": set(),
        "static_ok": {"/static/lib2.js": (200, "application/javascript", "window.__lib2 = true;")},
    }


SITES.update({"web5": web5_site, "api5": api5_site, "comp5": comp5_site})


class Handler(BaseHTTPRequestHandler):
    cfg: dict = {}
    hits: Counter
    lock: threading.Lock
    state: dict

    def log_message(self, *a) -> None:
        pass

    def _send(self, code: int, ctype: str, body: str | bytes) -> None:
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text") else ""))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self) -> None:
        path = self.path.split("?")[0]
        with self.lock:
            self.hits[f"{self.command} {path}"] += 1
            n = self.hits[f"{self.command} {path}"]
            outage = self.state.get("outage", False)
        if outage:  # simulated infrastructure outage: drop the connection without any answer
            self.connection.close()
            return
        cfg = self.cfg
        if path in cfg["flaky_first"]:
            if n <= cfg["flaky_first"][path]:
                return self._send(500, "application/json", '{"error":"transient upstream hiccup"}')
            ok = cfg.get("static_ok", {}).get(path)
            return self._send(*(ok or ok_json()))
        if path in cfg["alternate"]:
            if n % 2 == 1:
                return self._send(500, "application/json", '{"error":"intermittent failure"}')
            return self._send(*ok_json())
        if path in cfg.get("every_nth", {}):  # AIBV v3 (held-out-4): requests 1, 1+k, 1+2k, ... fail
            if (n - 1) % cfg["every_nth"][path] == 0:
                return self._send(500, "application/json", '{"error":"sparse intermittent failure"}')
            return self._send(*ok_json())
        if path in cfg["fixed"]:
            return self._send(*cfg["fixed"][path])
        entry = cfg["routes"].get(path)
        if entry is None:
            return self._send(404, "text/html", page("Not found", "<p>404 Not Found</p>"))
        self._send(*entry)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _handle


class ResearchServer:
    def __init__(self, site: str, port: int = 0) -> None:
        self.site = site
        handler = type(
            "H",
            (Handler,),
            {"cfg": SITES[site](), "hits": Counter(), "lock": threading.Lock(), "state": {"outage": False}},
        )
        self.handler = handler
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return self.httpd.server_address[1]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def set_outage(self, on: bool) -> None:
        self.handler.state["outage"] = on

    def start(self) -> ResearchServer:
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


if __name__ == "__main__":
    s = ResearchServer(sys.argv[1] if len(sys.argv) > 1 else "web", int(sys.argv[2]) if len(sys.argv) > 2 else 8811).start()
    print(f"{s.site} research site on {s.url} (Ctrl+C to stop)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        s.stop()
