"""Phase 8 browser end-to-end test of the real web application: real Chromium, the Vite frontend, the FastAPI backend, Redis + Celery, real Supabase, the real
orchestrator scanning the local faulty benchmark website. Needs the stack: `python scripts/run_stack.py --frontend --demo-site` (skipped/BLOCKED otherwise).
Screenshots go to docs/screenshots/phase8/. Test accounts are created through the Auth admin API and deleted afterwards."""

from __future__ import annotations

import uuid
from pathlib import Path

import httpx
import pytest

from app.config.settings import Settings
from app.product.db import Supa

pw = pytest.importorskip("playwright.sync_api")
ROOT = Path(__file__).resolve().parents[2]
SHOTS = ROOT / "docs" / "screenshots" / "phase8"
FRONT, API, SITE = "http://127.0.0.1:5173", "http://127.0.0.1:8000", "http://127.0.0.1:8801"
BASE = Settings()
PASSWORD = "Test-Pass-" + uuid.uuid4().hex[:10]


def _up(url: str) -> bool:
    try:
        return httpx.get(url, timeout=3).status_code < 500
    except httpx.HTTPError:
        return False


pytestmark = pytest.mark.skipif(
    not (_up(FRONT) and _up(API + "/api/v1/health") and _up(SITE) and BASE.supabase_url),
    reason="BLOCKED: stack not running (python scripts/run_stack.py --frontend --demo-site)",
)


@pytest.fixture(scope="module")
def users():  # noqa: ANN201
    db = Supa(BASE)
    out = {}
    for n in ("a", "b"):
        email = f"autofix-ui-{n}-{uuid.uuid4().hex[:8]}@example.test"
        out[n] = {"email": email, "id": db.admin_create_user(email, PASSWORD)}
    yield out
    for u in out.values():
        db.admin_delete_user(u["id"])


@pytest.fixture(scope="module")
def browser():  # noqa: ANN201
    SHOTS.mkdir(parents=True, exist_ok=True)
    with pw.sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


def shot(page, name: str) -> None:  # noqa: ANN001
    page.screenshot(path=str(SHOTS / f"{name}.png"), full_page=True)


def login(page, email: str) -> None:  # noqa: ANN001
    page.goto(FRONT + "/login")
    page.get_by_test_id("login-email").fill(email)
    page.get_by_test_id("login-password").fill(PASSWORD)
    page.get_by_test_id("login-submit").click()
    page.get_by_test_id("dashboard-overview").wait_for(timeout=20000)


def no_horizontal_scroll(page) -> bool:  # noqa: ANN001
    return bool(page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"))


def test_public_pages_and_authentication_errors(browser, users) -> None:  # noqa: ANN001
    page = browser.new_page(viewport={"width": 1366, "height": 850})
    page.goto(FRONT + "/")
    page.get_by_test_id("landing").wait_for()
    assert page.get_by_test_id("limitations").is_visible()
    shot(page, "01-landing")
    page.goto(FRONT + "/app")  # protected: redirected to the login page
    page.get_by_test_id("login-email").wait_for()
    assert "/login" in page.url
    page.get_by_test_id("login-email").fill(users["a"]["email"])
    page.get_by_test_id("login-password").fill("wrong-password-123")
    page.get_by_test_id("login-submit").click()
    page.get_by_test_id("login-error").wait_for(timeout=15000)
    shot(page, "02-login-error")
    page.goto(FRONT + "/register")
    page.get_by_test_id("register-email").fill("someone@example.test")
    page.get_by_test_id("register-password").fill("Abcdefgh12345")
    page.get_by_test_id("register-confirm-password").fill("different-123456")
    page.get_by_test_id("register-submit").click()
    # field-level validation (the form no longer shows one generic error box): the mismatch and the unticked terms are both reported
    page.get_by_text("Passwords do not match.").wait_for(timeout=5000)
    assert page.get_by_text("You must accept the Terms and Privacy Policy.").is_visible()
    shot(page, "03-register-validation")
    page.close()


def test_login_lands_on_the_single_scan_page_and_refuses_private_targets(browser, users) -> None:  # noqa: ANN001
    """The product has ONE section: Scan. Login lands there, the old dashboard/repairs/devices pages are gone, and a private address is refused."""
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    page.goto(FRONT + "/login")
    page.get_by_test_id("login-email").fill(users["a"]["email"])
    page.get_by_test_id("login-password").fill(PASSWORD)
    page.get_by_test_id("login-submit").click()
    page.get_by_test_id("safe-hero").wait_for(timeout=20000)
    assert page.url.rstrip("/").endswith("/app/scan")
    assert page.get_by_test_id("safe-url").is_visible()
    shot(page, "04-scan-page")
    assert no_horizontal_scroll(page)
    page.goto(FRONT + "/app/dashboard")  # removed section: not found, not a half-working page
    assert page.get_by_test_id("dashboard-overview").count() == 0
    page.goto(FRONT + "/app/scan")
    page.get_by_test_id("safe-url").fill("http://127.0.0.1:9/")
    page.get_by_test_id("safe-submit").click()
    page.get_by_test_id("safe-error").wait_for(timeout=20000)
    page.close()
