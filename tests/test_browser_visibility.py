"""Real-browser coverage for the ASP card "What datRail couldn't see".

Same launch pattern as tests/test_browser_asp_write_routes.py: a throwaway
database, a subprocess `raildash serve`, and headless Chromium on the page.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

from raildash.store import Store
from raildash.visibility import NOT_COLLECTED
from test_browser_asp_write_routes import _free_port, _wait_until_ready


ROOT = Path(__file__).parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


def _card_text(tmp_path: Path, fixture: str) -> str:
    """The card's text on a dashboard holding one ASP. One ASP, so one card:
    the page's parallel /state reads of several ASPs can meet an unlocked
    shared SQLite connection (a known, separate issue in Store)."""
    database = tmp_path / "raildash.db"
    store = Store(database)
    store.load_asp((FIXTURES / fixture).read_bytes())
    store.close()

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [
            sys.executable, "-m", "raildash.cli",
            "--db", str(database),
            "serve", "--host", "127.0.0.1", "--port", str(port),
        ],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_until_ready(url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page()
            errors: list[str] = []
            page.on(
                "console",
                lambda message: errors.append(message.text) if message.type == "error" else None,
            )
            page.on("pageerror", lambda error: errors.append(str(error)))

            page.goto(url, wait_until="networkidle")
            section = page.locator(".asp-visibility")
            section.wait_for()
            text = section.inner_text()
            assert errors == []
            browser.close()
            return text
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_the_asp_card_lists_what_datrail_couldnt_see(tmp_path):
    # The v1 fixture's approval_policy is BLIND (GATEWAY_MANAGED).
    text = _card_text(tmp_path, "evidence-bundle-v1.json")

    assert "What datRail couldn't see" in text
    assert "⊘ BLIND" in text
    assert "approval_policy" in text
    assert "Reason: a gateway outside the agent manages it" in text
    assert "evidence: declared" in text
    assert "absence is NOT evidence of restriction" in text
    assert "RailMon answered every attribute" not in text
    for entry in NOT_COLLECTED:
        assert entry in text


def test_an_asp_with_no_gaps_says_railmon_answered_every_attribute(tmp_path):
    # The v2 fixture answers every attribute it carries.
    text = _card_text(tmp_path, "evidence-bundle-v2-two-agents.json")

    assert "RailMon answered every attribute this ASP's rule pack collects." in text
    assert "BLIND" not in text
    for entry in NOT_COLLECTED:
        assert entry in text
