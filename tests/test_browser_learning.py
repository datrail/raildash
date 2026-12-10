"""Real-browser coverage for DR-370 step 2: the learning card and its review.

Same launch pattern as `test_browser_guardrail.py`. An ASP stored with no
baseline starts the agent's learning period; the card says so, *Review now*
opens the screen, a 409 from the adopt draws the screen again with the
reason on top, and one Adopt makes the baseline and the guardrail with the
checked would-be violation allowed.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from raildash.store import Store
from test_browser_asp_write_routes import _free_port, _wait_until_ready
from test_guardrail import DEMO_LISTENER
from test_guardrail_custody import asp

ROOT = Path(__file__).parent.parent
TIMEOUT = 20_000  # the page polls every 5 s


def test_a_learning_agent_is_reviewed_and_adopted_in_one_step(tmp_path):
    database = tmp_path / "raildash.db"
    store = Store(database)
    store.load_asp(json.dumps(asp(listeners=[DEMO_LISTENER])).encode())
    store.close()

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-m", "raildash.cli", "--db", str(database),
         "serve", "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    adopts: list[dict] = []
    try:
        _wait_until_ready(url, process)
        token = Path(f"{database}.token").read_text().strip()
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page()
            page.on("request", lambda req: adopts.append(
                {"token": req.headers.get("x-raildash-token"), "body": json.loads(req.post_data or "{}")}
            ) if req.method == "POST" and req.url.endswith("/learning/adopt") else None)
            page.goto(url)
            card = page.locator("#guardrail-body .guardrail-card")
            state = card.locator(".asp-state")
            expect(state).to_have_text("Learning, 24 h left", timeout=TIMEOUT)
            learning = card.locator(".learning-period")
            expect(learning).to_contain_text("1 ASP received so far")
            expect(card.locator(".guardrail-proposal")).to_have_count(0)

            learning.locator("summary", has_text="Review now").click()
            review = learning.locator(".learning-review-body")
            expect(review).to_contain_text("approves what the agent did while it learned", timeout=TIMEOUT)
            expect(review).to_contain_text("Nothing changed between the period's first ASP and this one.")
            expect(review).to_contain_text("of this agent's requests from")
            box = review.locator(".learning-would-be li", has_text="tcp/127.0.0.1/8443").locator("input")
            expect(box).to_be_checked()

            # A request that arrived after the screen was drawn: the server
            # answers 409, and the screen is drawn again with the reason.
            answered = {"n": 0}

            def first_is_stale(route):
                if answered["n"] == 0:
                    answered["n"] += 1
                    route.fulfill(status=409, content_type="application/json", body=json.dumps(
                        {"detail": "what the agent did changed since this screen was shown; review it again"}))
                else:
                    route.continue_()

            page.route("**/learning/adopt", first_is_stale)
            review.get_by_role("button", name="Adopt", exact=True).click()
            expect(learning.locator(".learning-notice")).to_contain_text(
                "This is the screen as it is now.", timeout=TIMEOUT)
            # The poll doesn't redraw an open review under the user.
            page.wait_for_timeout(6_000)
            expect(learning.locator(".learning-notice")).to_have_count(1)

            learning.get_by_role("button", name="Adopt", exact=True).click()
            # The listener was allowed in g1; no heartbeat yet, so Unverified.
            expect(state).to_have_text("Unverified", timeout=TIMEOUT)
            expect(card.locator(".asp-subject")).to_have_text("version g1")
            expect(card.locator(".learning-period")).to_have_count(0)
            expect(card.locator("tr", has_text="tcp/127.0.0.1/8443")).to_have_count(0)
            browser.close()
    finally:
        process.terminate()
        process.communicate(timeout=10)

    assert len(adopts) == 2, adopts
    assert all(sent["token"] == token for sent in adopts)
    assert adopts[-1]["body"]["version"] == "v1.0"
    assert len(adopts[-1]["body"]["allow"]) == 1

    store = Store(database)
    try:
        [agent] = store.guardrail_agents()
        assert agent["learning"] is None
        assert agent["active_version"]["version"] == "g1"
    finally:
        store.close()
