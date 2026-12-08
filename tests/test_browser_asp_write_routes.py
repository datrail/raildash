"""Real-browser coverage for DR-120's ASP write-action UI.

Same launch pattern as tests/test_browser.py: a throwaway database, a
subprocess `raildash serve`, and headless Chromium driving the actual page --
so this proves the write routes and the UI wired to them work together, not
just that each layer works in isolation.
"""

from __future__ import annotations

import copy
import json
import socket
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path
from urllib.request import urlopen

from playwright.sync_api import sync_playwright

from raildash.asp import parse_bundle
from raildash.store import Store


ROOT = Path(__file__).parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "evidence-bundle-v1.json"


def _free_port() -> int:
    with closing(socket.socket()) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _wait_until_ready(url: str, process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise AssertionError(
                f"RailDash exited before startup ({process.returncode})\n"
                f"stdout:\n{stdout}\nstderr:\n{stderr}"
            )
        try:
            with urlopen(f"{url}/webhook/health", timeout=0.2) as response:
                if response.status == 200:
                    return
        except OSError:
            time.sleep(0.05)
    raise AssertionError("RailDash did not become ready within 10 seconds")


def _drifted_bundle_bytes(*, bundle_id: str, destination: str) -> bytes:
    value = copy.deepcopy(parse_bundle(FIXTURE.read_bytes()))
    value["bundle_id"] = bundle_id
    value["collected_at"] = "2026-09-24T02:00:00Z"
    value["attributes"]["declared_destinations"]["value"] = [destination]
    return json.dumps(value, sort_keys=True).encode()


SANDBOX_ATTRIBUTE_NAMES = ("container_identity", "image_digest", "mounts", "deployment")


def _v2_bundle_bytes_no_deployment_identity(*, bundle_id: str) -> bytes:
    """A v2 bundle (DR-109) with two agent scopes and no deployment identity,
    so it resolves to the `local_agent_keys` identity kind -- the case
    `identityLabel` in app.js needs a real branch for, since its value is a
    list rather than the string/object every other kind carries."""
    value = copy.deepcopy(parse_bundle(FIXTURE.read_bytes()))
    value["bundle_id"] = bundle_id
    value["bundle_version"] = 2
    inputs = value.pop("inputs_attempted")
    attributes = value.pop("attributes")
    sandbox_attributes = {
        name: attributes.pop(name) for name in SANDBOX_ATTRIBUTE_NAMES if name in attributes
    }
    sandbox_attributes["deployment"]["status"] = "ABSENT"
    sandbox_attributes["deployment"]["value"] = None
    del sandbox_attributes["deployment"]["authored_by"]
    value["sandbox"] = {"inputs_attempted": inputs, "attributes": sandbox_attributes}
    value["agents"] = [
        {"agent_key": "aardvark", "discovery_status": "available", "inputs_attempted": inputs, "attributes": attributes},
        {"agent_key": "executor", "discovery_status": "available", "inputs_attempted": inputs, "attributes": copy.deepcopy(attributes)},
    ]
    return json.dumps(value, sort_keys=True).encode()


def test_asp_write_actions_drive_the_full_custody_flow_from_the_ui(tmp_path):
    database = tmp_path / "raildash.db"
    drifted_path = tmp_path / "drifted-bundle.json"
    drifted_path.write_bytes(
        _drifted_bundle_bytes(bundle_id="bnd-browser-drift", destination="browser.example")
    )

    # Only the very first ASP for this identity is pre-loaded, and
    # deliberately never locked -- so the UI's first-ASP auto-offer banner is
    # what greets the page, exactly the scenario DR-120 asks for.
    store = Store(database)
    store.load_asp(FIXTURE.read_bytes())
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
            assert page.title() == "RailDash"

            # The page injects its own local write token; the UI's own fetch
            # calls must be able to read it back out of the DOM.
            token = page.locator('meta[name="raildash-token"]').get_attribute("content")
            assert token

            # --- 1. First-ASP auto-offer: lock and activate in one click ---
            card = page.locator(".asp-state-card").first
            assert "lock this as your alignment baseline" in card.inner_text().lower()

            with page.expect_response(
                lambda response: response.url.endswith("/baseline") and response.status == 201
            ):
                card.get_by_role("button", name="Lock this as your alignment baseline").click()
            # Locking and switching to it immediately self-compares the ASP
            # against the version that is now its own baseline -> aligned.
            page.wait_for_selector(".asp-state-card:has-text('Aligned')")

            # --- 2. Drag-and-drop / file-upload ingest of a drifted bundle ---
            page.locator("#asp-upload-input").set_input_files(str(drifted_path))
            page.wait_for_selector("#asp-upload-status:has-text('Loaded as asp-')")
            page.wait_for_selector(".asp-state-card:has-text('Drift detected')")

            # --- 3. Drift explained: the per-attribute old/new detail ---
            drifted_card = page.locator(".asp-state-card", has_text="Drift detected").first
            diff_text = drifted_card.locator(".asp-diff-table").inner_text()
            assert "declared_destinations" in diff_text
            assert "browser.example" in diff_text

            # --- 4. Accept the drifted state as a new baseline ---
            accept_button = drifted_card.get_by_role(
                "button", name="Accept new state as new baseline"
            )
            with page.expect_response(
                lambda response: "/accept-drift" in response.url and response.status == 201
            ):
                accept_button.click()
            page.wait_for_selector(".asp-state-card:has-text('Aligned')")

            # --- 5. Switch back to the first locked version -> drift returns ---
            aligned_card = page.locator(".asp-state-card", has_text="Aligned").first
            aligned_card.locator("select").select_option(label="v1.0")
            with page.expect_response(
                lambda response: "/switch" in response.url and response.status == 200
            ):
                aligned_card.get_by_role("button", name="Switch").click()
            page.wait_for_selector(".asp-state-card:has-text('Drift detected')")

            # --- 6. Inspect evidence toggles the parsed bundle inline ---
            some_card = page.locator(".asp-state-card").first
            some_card.get_by_role("button", name="Inspect evidence").click()
            page.wait_for_selector(".asp-bundle-view")
            assert "bundle_id" in some_card.locator(".asp-bundle-view").inner_text()

            # DR-245: the poll's redraw keeps the view open, scrolled where it
            # was, without fetching the bundle again.
            bundle_fetches: list[str] = []
            page.on(
                "request",
                lambda request: bundle_fetches.append(request.url)
                if request.url.endswith("/bundle") else None,
            )
            view = page.locator(".asp-bundle-view")
            view.evaluate("node => { node.scrollTop = 30; node.dataset.drawnBefore = '1'; }")
            assert view.evaluate("node => node.scrollTop") == 30
            # The panel is swapped whole, never emptied while the poll fetches,
            # so the page keeps its length and scroll position.
            page.evaluate(
                "() => { const body = document.getElementById('asp-alignment-body');"
                " window.aspPanelEmptied = false;"
                " new MutationObserver(() => { if (!body.childElementCount)"
                " window.aspPanelEmptied = true; }).observe(body, { childList: true }); }"
            )
            with page.expect_response(lambda response: "/api/alignments" in response.url):
                page.locator("#refresh").click()
            page.wait_for_function(
                "() => { const v = document.querySelector('.asp-bundle-view');"
                " return v && !v.dataset.drawnBefore; }"
            )
            assert view.count() == 1
            assert view.evaluate("node => node.scrollTop") == 30
            assert bundle_fetches == []
            assert page.evaluate("() => window.aspPanelEmptied") is False
            # A poll that changes nothing keeps the very same view, so a
            # selection in it survives.
            view.evaluate("node => { node.sameNode = true; }")
            draws = page.evaluate("() => Number(document.getElementById('asp-alignment-body').dataset.draws)")
            page.locator("#refresh").click()
            page.wait_for_function(
                "(before) => Number(document.getElementById('asp-alignment-body').dataset.draws) > before",
                arg=draws,
            )
            assert view.evaluate("node => node.sameNode") is True
            some_card = page.locator(".asp-state-card").first
            some_card.get_by_role("button", name="Hide evidence").click()
            assert page.locator(".asp-bundle-view").count() == 0

            # --- 7. Retention settings: view, save, and prune ---
            page.locator("#asp-retention summary").click()
            assert page.locator("#asp-retention-keep").input_value() != ""
            page.locator("#asp-retention-keep").fill("5")
            page.locator("#asp-retention-days").fill("14")
            with page.expect_response(
                lambda response: "/api/settings/asp-retention" in response.url
                and response.request.method == "POST"
            ):
                page.locator("#asp-retention-save").click()
            page.wait_for_selector("#asp-retention-status:has-text('Saved')")

            with page.expect_response(
                lambda response: "/api/asps/prune" in response.url and response.status == 200
            ):
                page.locator("#asp-retention-prune").click()
            page.wait_for_selector("#asp-retention-status:has-text('Pruned')")

            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_write_routes_reject_a_forged_token_from_outside_the_page(tmp_path):
    """The token is a same-origin CSRF defense: it must reject a wrong value,
    not merely accept whatever a script sends."""
    database = tmp_path / "raildash.db"
    store = Store(database)
    loaded = store.load_asp(FIXTURE.read_bytes())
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
            page.goto(url, wait_until="networkidle")

            status = page.evaluate(
                """async ({ aspId }) => {
                    const res = await fetch(`/api/asps/${aspId}/lock`, {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-RailDash-Token": "not-the-real-token",
                        },
                        body: JSON.stringify({ version: "v1.0" }),
                    });
                    return res.status;
                }""",
                {"aspId": loaded["asp_id"]},
            )
            assert status == 403
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_a_v2_asps_multi_agent_identity_renders_as_a_readable_list(tmp_path):
    """DR-109 M1: RailDash now stores and displays a v2 ASP. Its identity
    value is a list (`local_agent_keys`), unlike every other identity kind's
    string/object -- catches the card falling back to `String([...])`,
    which collapses to an unlabeled, comma-less run of the raw keys."""
    database = tmp_path / "raildash.db"
    store = Store(database)
    store.load_asp(_v2_bundle_bytes_no_deployment_identity(bundle_id="bnd-browser-v2"))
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
            title = page.locator(".asp-state-card h3").first.inner_text()
            assert title == "aardvark, executor"

            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_a_v2_baseline_locks_from_the_ui_and_drift_names_the_agent(tmp_path):
    """DR-109: a multi-agent collection used to fail on "Lock this as your
    alignment baseline"; it now locks, and a sibling that vanished shows up
    as drift on that agent, not as an unlabeled attribute list."""
    database = tmp_path / "raildash.db"
    store = Store(database)
    store.load_asp(_v2_bundle_bytes_no_deployment_identity(bundle_id="bnd-browser-v2-lock"))
    store.close()

    vanished = json.loads(
        _v2_bundle_bytes_no_deployment_identity(bundle_id="bnd-browser-v2-vanished")
    )
    vanished["collected_at"] = "2026-09-24T05:00:00Z"
    vanished["agents"][1]["discovery_status"] = "not_found"
    vanished["agents"][1]["attributes"] = {}
    vanished_path = tmp_path / "vanished-bundle.json"
    vanished_path.write_text(json.dumps(vanished, sort_keys=True))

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
            card = page.locator(".asp-state-card").first
            with page.expect_response(
                lambda response: response.url.endswith("/baseline") and response.status == 201
            ):
                card.get_by_role("button", name="Lock this as your alignment baseline").click()
            page.wait_for_selector(".asp-state-card:has-text('Aligned')")

            page.locator("#asp-upload-input").set_input_files(str(vanished_path))
            page.wait_for_selector("#asp-upload-status:has-text('Loaded as asp-')")
            page.wait_for_selector(".asp-state-card:has-text('Drift detected')")

            drifted_card = page.locator(".asp-state-card", has_text="Drift detected").first
            diff_text = drifted_card.locator(".asp-diff-table").inner_text()
            assert "AGENT_CHANGED · agent executor" in diff_text
            assert '"not_found"' in diff_text
            assert "ATTRIBUTE_REMOVED · executor · approval_policy" in diff_text
            assert "aardvark" not in diff_text

            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def _serve(database: Path) -> tuple[subprocess.Popen[str], str]:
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
    _wait_until_ready(url, process)
    return process, url


def _stop(process: subprocess.Popen[str]) -> None:
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def test_empty_state_explains_railmon_auto_delivery(tmp_path):
    database = tmp_path / "raildash.db"
    process, url = _serve(database)
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(url, wait_until="networkidle")
            empty = page.locator(".asp-empty")
            empty.wait_for()
            text = empty.inner_text()
            assert f"RAIL_RAILDASH_URL={url}" in text
            assert f"RAIL_RAILDASH_TOKEN=\"$(cat {database}.token)\"" in text
            assert "--interval" in text
            assert f"raildash --db {database} asp load evidence-bundle.json" in text
            assert f"{url}/v1/evidence-bundles" in text
            browser.close()
    finally:
        _stop(process)


def test_history_locks_an_older_asp_downloads_exact_bytes_and_accepts_once(tmp_path):
    database = tmp_path / "raildash.db"
    oldest_bytes = FIXTURE.read_bytes()
    # Pretty-printed differently from anything RailDash would write, so a
    # download that reserialized the JSON could not match.
    middle_value = json.loads(
        _drifted_bundle_bytes(bundle_id="bnd-history-middle", destination="middle.example")
    )
    middle_bytes = json.dumps(middle_value, indent=5).encode() + b"\n\n"
    newest_bytes = _drifted_bundle_bytes(
        bundle_id="bnd-history-newest", destination="newest.example"
    )
    store = Store(database)
    oldest = store.load_asp(oldest_bytes)
    middle = store.load_asp(middle_bytes)
    newest = store.load_asp(newest_bytes)
    store.close()

    process, url = _serve(database)
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page(accept_downloads=True)
            errors: list[str] = []
            page.on(
                "console",
                lambda message: errors.append(message.text) if message.type == "error" else None,
            )
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(url, wait_until="networkidle")

            rows = page.locator(".asp-history-table tbody tr")
            assert rows.count() == 3
            assert [rows.nth(i).get_attribute("data-asp-id") for i in range(3)] == [
                newest["asp_id"], middle["asp_id"], oldest["asp_id"]
            ]
            assert "latest" in rows.nth(0).inner_text().lower()
            assert all("Candidate" in rows.nth(i).inner_text() for i in range(3))

            # Lock the oldest one as the baseline from the history list.
            oldest_row = page.locator(f'tr[data-asp-id="{oldest["asp_id"]}"]')
            with page.expect_response(
                lambda response: response.url.endswith("/baseline") and response.status == 201
            ):
                oldest_row.get_by_role("button", name="Lock as baseline").click()
            page.wait_for_selector(
                f'tr[data-asp-id="{oldest["asp_id"]}"]:has-text("Current baseline · v1.0")'
            )
            newest_row = page.locator(f'tr[data-asp-id="{newest["asp_id"]}"]')
            assert "1 change from v1.0" in newest_row.inner_text()
            page.wait_for_selector(".asp-state-card:has-text('Drift detected')")

            # Download the middle one: exactly the bytes that were received.
            middle_row = page.locator(f'tr[data-asp-id="{middle["asp_id"]}"]')
            with page.expect_download() as download_info:
                middle_row.get_by_role("button", name=f"Download {middle['asp_id']} as received").click()
            download = download_info.value
            assert download.suggested_filename == f"{middle['asp_id']}.json"
            assert Path(download.path()).read_bytes() == middle_bytes

            # Accept the drift, switch back, and accept again: one version only.
            drifted_card = page.locator(".asp-state-card", has_text="Drift detected").first
            with page.expect_response(
                lambda response: "/accept-drift" in response.url and response.status == 201
            ):
                drifted_card.get_by_role("button", name="Accept new state as new baseline").click()
            page.wait_for_selector(".asp-state-card:has-text('Aligned')")
            card = page.locator(".asp-state-card").first
            card.locator("select").select_option(label="v1.0")
            with page.expect_response(
                lambda response: "/switch" in response.url and response.status == 200
            ):
                card.get_by_role("button", name="Switch").click()
            drifted_card = page.locator(".asp-state-card", has_text="Drift detected").first
            drifted_card.wait_for()
            with page.expect_response(
                lambda response: "/accept-drift" in response.url and response.status == 200
            ):
                drifted_card.get_by_role("button", name="Accept new state as new baseline").click()
            page.wait_for_selector(".asp-state-card:has-text('Aligned')")
            versions = json.loads(urlopen(f"{url}/api/alignments").read())["items"]
            assert sorted(v["version"] for v in versions) == ["v1.0", "v2.0"]

            # The oldest is now only locked; one click (no label) restores it.
            page.wait_for_selector(
                f'tr[data-asp-id="{oldest["asp_id"]}"]:has-text("Locked · v1.0")'
            )
            oldest_row = page.locator(f'tr[data-asp-id="{oldest["asp_id"]}"]')
            with page.expect_response(
                lambda response: response.url.endswith("/baseline") and response.status == 200
            ):
                oldest_row.get_by_role("button", name="Use as baseline").click()
            page.wait_for_selector(
                f'tr[data-asp-id="{oldest["asp_id"]}"]:has-text("Current baseline · v1.0")'
            )
            versions = json.loads(urlopen(f"{url}/api/alignments").read())["items"]
            assert len(versions) == 2

            assert errors == []
            browser.close()
    finally:
        _stop(process)


def test_history_pager_keeps_keyboard_focus(tmp_path):
    database = tmp_path / "raildash.db"
    store = Store(database)
    for index in range(21):
        store.load_asp(
            _drifted_bundle_bytes(bundle_id=f"bnd-page-{index}", destination=f"p{index}.example")
        )
    store.close()

    process, url = _serve(database)
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(url, wait_until="networkidle")
            history = page.locator(".asp-history")
            assert history.locator("tbody tr").count() == 20
            history.get_by_role("button", name="Older").focus()
            page.keyboard.press("Enter")
            page.wait_for_selector(".asp-history .pager-text:has-text('21–21 of 21')")
            # "Older" is disabled on the last page, so focus moves to "Newer".
            assert page.evaluate("document.activeElement.textContent") == "Newer"
            page.keyboard.press("Enter")
            page.wait_for_selector(".asp-history .pager-text:has-text('1–20 of 21')")
            assert page.evaluate("document.activeElement.textContent") == "Older"
            browser.close()
    finally:
        _stop(process)


def test_a_drift_only_in_what_datrail_could_see_says_so(tmp_path):
    """DR-359: after a scan-only baseline, RailMon reading the tool names
    (BLIND -> ANSWERED) is drift, but the card says it is only in what
    datRail could see, not something new the agent did."""
    database = tmp_path / "raildash.db"
    store = Store(database)
    baseline = store.load_asp(FIXTURE.read_bytes())
    version = store.lock_alignment(baseline["asp_id"], "v1.0")
    store.switch_alignment(version["alignment_version_id"])
    value = copy.deepcopy(parse_bundle(FIXTURE.read_bytes()))
    value["bundle_id"] = "bnd-browser-visibility"
    value["collected_at"] = "2026-09-24T03:00:00Z"
    value["attributes"]["tool_names"] = {
        "status": "ANSWERED", "tier": "observed", "value": ["search"], "authored_by": "none",
    }
    store.load_asp(json.dumps(value, sort_keys=True).encode())
    store.close()

    process, url = _serve(database)
    try:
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
            page.wait_for_selector(".asp-state-card:has-text('Drift detected') .drift-cause-summary")
            card = page.locator(".asp-state-card", has_text="Drift detected").first
            summary = card.locator(".drift-cause-summary")
            assert "Every change here is only in what datRail could see" in summary.inner_text()
            tag = card.locator(".asp-diff-row", has_text="tool_names").locator(".drift-cause")
            assert tag.get_attribute("data-cause") == "visibility"
            assert "not necessarily the agent" in tag.inner_text()
            # A capped result never claims every change: the ones cut off may
            # be the agent's.
            capped = page.evaluate(
                """() => driftCauseSummary({cause_counts: {agent: 0, visibility: 500},
                    change_count: 612, truncated: true}).textContent"""
            )
            assert "Every change" not in capped
            assert "112 more weren't kept and may be the agent's" in capped
            mixed = page.evaluate(
                """() => driftCauseSummary({cause_counts: {agent: 1, visibility: 2},
                    change_count: 3, truncated: false}).textContent"""
            )
            assert mixed.startswith("2 of the 3 changes shown")
            assert errors == []
            browser.close()
    finally:
        _stop(process)
