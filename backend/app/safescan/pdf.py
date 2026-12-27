"""Turns the self-contained report page (made in the user's browser) into a PDF in memory. Nothing is written to disk or the database.

The page is the user's own report, but it is still treated as untrusted: JavaScript is off and every request that is not an inline `data:` image is refused,
so rendering it cannot reach the network, local files or internal addresses."""

from __future__ import annotations

import threading

from playwright.sync_api import Route, sync_playwright

MAX_HTML_BYTES = 12 * 1024 * 1024
_slots = threading.BoundedSemaphore(2)


class PdfBusy(Exception):
    pass


def _only_inline(route: Route) -> None:
    if route.request.url.startswith(("data:", "about:")):
        route.continue_()
    else:
        route.abort()


def html_to_pdf(html: str, *, timeout_ms: int = 30000) -> bytes:
    if not _slots.acquire(timeout=5):
        raise PdfBusy("too many reports are being prepared, try again in a moment")
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(args=["--disable-dev-shm-usage"])
            try:
                ctx = browser.new_context(java_script_enabled=False, accept_downloads=False)
                ctx.route("**/*", _only_inline)
                page = ctx.new_page()
                page.set_default_timeout(timeout_ms)
                page.set_content(html, wait_until="load")
                page.emulate_media(media="print")
                return page.pdf(
                    format="A4",
                    print_background=True,
                    margin={"top": "14mm", "bottom": "14mm", "left": "12mm", "right": "12mm"},
                )
            finally:
                browser.close()
    finally:
        _slots.release()
