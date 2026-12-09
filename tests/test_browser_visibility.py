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


def test_the_asp_card_lists_what_datrail_couldnt_see(tmp_path):
    database = tmp_path / "raildash.db"
    store = Store(database)
    # The v1 fixture's approval_policy is BLIND (GATEWAY_MANAGED); the v2
    # fixture answers every attribute it carries.
    store.load_asp((FIXTURES / "evidence-bundle-v1.json").read_bytes())
    store.load_asp((FIXTURES / "evidence-bundle-v2-two-agents.json").read_bytes())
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
            sections = page.locator(".asp-visibility")
            sections.nth(1).wait_for()
            texts = [sections.nth(index).inner_text() for index in range(sections.count())]
            assert len(texts) == 2
            blind = next(text for text in texts if "approval_policy" in text)
            answered = next(text for text in texts if text is not blind)

            assert "What datRail couldn't see" in blind
            assert "⊘ BLIND" in blind
            assert "Reason: GATEWAY_MANAGED" in blind
            assert "evidence: declared" in blind
            assert "absence is NOT evidence of restriction" in blind
            assert "RailMon answered every attribute" not in blind
            for entry in NOT_COLLECTED:
                assert entry in blind

            assert "RailMon answered every attribute this ASP's rule pack collects." in answered
            assert "BLIND" not in answered
            for entry in NOT_COLLECTED:
                assert entry in answered

            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
