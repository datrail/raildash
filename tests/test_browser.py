"""Real-browser regression coverage for the ASP alignment dashboard."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path
from urllib.request import urlopen

import pytest
from playwright.sync_api import sync_playwright

from raildash.acceptance import run_acceptance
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


def test_asp_alignment_survives_refresh_focus_and_theme_switch(tmp_path):
    database = tmp_path / "raildash.db"
    run_acceptance(database, FIXTURE)
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "raildash.cli",
            "--db",
            str(database),
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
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
                lambda message: errors.append(message.text)
                if message.type == "error"
                else None,
            )
            page.on("pageerror", lambda error: errors.append(str(error)))

            page.goto(url, wait_until="networkidle")
            assert page.title() == "RailDash"
            assert page.locator("#conn-text").inner_text().lower() == "live"

            cards = page.locator(".asp-state-card")
            assert cards.count() == 1
            card = cards.first
            assert "comparison unavailable" in card.inner_text().lower()
            assert "CONTRACT_MISMATCH" in card.inner_text()
            # The acceptance bundle bumps the rule pack by one; the card says
            # so, so a re-lock reads as RailMon's change (DR-356).
            pack = json.loads(FIXTURE.read_text())["rule_pack_version"]
            assert card.locator(".asp-contract-change").inner_text().startswith(
                f"RailMon's rule pack upgraded from {pack} to {pack + 1},"
            )

            command = card.locator(".asp-command").first
            command.focus()
            assert command.evaluate("element => element === document.activeElement")
            page.wait_for_timeout(5_500)
            assert command.evaluate("element => element === document.activeElement")

            with page.expect_response(
                lambda response: "/api/asps?" in response.url
                and response.status == 200
            ):
                page.locator("#refresh").click()
            assert "CONTRACT_MISMATCH" in page.locator(".asp-state-card").inner_text()

            theme = page.locator("#theme")
            before = page.locator("html").get_attribute("data-theme")
            theme.click()
            after = page.locator("html").get_attribute("data-theme")
            assert after in {"light", "dark"}
            assert after != before
            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


@pytest.mark.parametrize("newer_pack", [False, True], ids=["same pack", "comparable newer pack"])
def test_the_card_says_the_sanitization_policy_changed_not_the_agent(tmp_path, newer_pack):
    # DR-345: neither the bundle version nor the rule pack is what makes the
    # two incomparable, so the card has to name what does.
    def stating(bundle_id, mode):
        value = json.loads(FIXTURE.read_text())
        value["bundle_id"] = bundle_id
        if newer_pack and mode == "none":
            value["rule_pack_compatible_from"] = value["rule_pack_version"]
            value["rule_pack_version"] += 1
        value["attributes"]["sanitization"] = {
            "value": {"mode": mode}, "status": "ANSWERED", "tier": "declared", "authored_by": "platform",
        }
        return json.dumps(value).encode()

    database = tmp_path / "raildash.db"
    store = Store(database)
    baseline = store.load_asp(stating("bnd-sanitized", "policy"))
    version = store.lock_alignment(baseline["asp_id"], "v1.0")
    store.switch_alignment(version["alignment_version_id"])
    store.load_asp(stating("bnd-unsanitized", "none"))
    store.close()
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-m", "raildash.cli", "--db", str(database),
         "serve", "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        _wait_until_ready(url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(url, wait_until="networkidle")
            card = page.locator(".asp-state-card").first
            assert "comparison unavailable" in card.inner_text().lower()
            text = card.locator(".asp-contract-change").inner_text()
            assert text.startswith("RailMon's sanitization setting or policy changed (RAIL_SANITIZE,")
            assert "That alone doesn't mean the agent changed." in text
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_the_header_says_where_alerts_go_only_when_they_are_on(tmp_path):
    for notify_url, expected in ((None, None), ("http://127.0.0.1:9/secret-path", "Alerts to 127.0.0.1: 0 sent")):
        port = _free_port()
        url = f"http://127.0.0.1:{port}"
        command = [sys.executable, "-m", "raildash.cli", "--db", str(tmp_path / "raildash.db"),
                   "serve", "--host", "127.0.0.1", "--port", str(port)]
        if notify_url:
            command += ["--notify-url", notify_url]
        env = {k: v for k, v in os.environ.items() if k != "RAILDASH_NOTIFY_URL"}
        process = subprocess.Popen(command, cwd=ROOT, env=env, text=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            _wait_until_ready(url, process)
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True)
                page = browser.new_page()
                page.goto(url, wait_until="networkidle")
                line = page.locator("#notify-status")
                if expected is None:
                    assert line.is_hidden()
                else:
                    assert line.inner_text() == expected
                    assert "secret-path" not in page.content()
                browser.close()
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


KEYED_FIXTURE = ROOT / "tests" / "fixtures" / "keyed-capture.jsonl"


def test_keyed_capture_gets_an_agent_filter_and_a_separate_unattributed_queue(tmp_path):
    # Rows the built RailMon binary emitted in railmon's
    # tests/ticket_claim_acceptance.py: planner's ticket agreed, executor's
    # named planner (conflict), critic sent none.
    database = tmp_path / "raildash.db"
    subprocess.run(
        [sys.executable, "-m", "raildash.cli", "--db", str(database), "load", str(KEYED_FIXTURE)],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-m", "raildash.cli", "--db", str(database), "serve",
         "--host", "127.0.0.1", "--port", str(port)],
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
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on(
                "console",
                lambda message: errors.append(message.text) if message.type == "error" else None,
            )
            page.goto(url, wait_until="networkidle")

            # The default lane still lists every row.
            assert page.locator("#log tr").count() == 3
            assert "example.test" in page.locator("#log").inner_text()

            queue = page.locator("#unattributed-panel")
            assert queue.is_visible()
            rows = page.locator("#unattributed tr")
            assert rows.count() == 1
            text = rows.first.inner_text()
            assert "conflict" in text
            assert "TICKET_CLAIM_CONFLICT" in text
            assert "executor" in text

            agent = page.locator("#f-agent")
            assert page.locator("#f-agent-field").is_visible()
            options = agent.locator("option").all_inner_texts()
            assert options == ["any agent", "critic", "planner"]
            with page.expect_response(lambda r: "agent_key=planner" in r.url and "/api/profile" in r.url):
                agent.select_option("planner")
            page.wait_for_function("document.querySelectorAll('#log tr').length === 1")
            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_capture_drift_shows_an_image_upload_burst(tmp_path):
    """DR-132: same host, method and model, but one capture uploads images."""
    from raildash.ingest import normalise
    from raildash.store import Store

    def call(interaction_id: str, content) -> dict:
        return {
            "interaction_id": interaction_id,
            "request": {
                "method": "POST",
                "path": "/v1/messages",
                "headers": {"host": "api.anthropic.com", "content-type": "application/json"},
                "body": {"model": "claude-sonnet-5", "messages": [{"role": "user", "content": content}]},
            },
            "response": {"status_code": 200},
        }

    image = [{"type": "image", "source": {"type": "base64", "data": "iVBORw0KGgo"}}]
    database = tmp_path / "raildash.db"
    store = Store(database)
    for session_id, rows in (
        ("text-only", [call(f"t{i}", "hello") for i in range(3)]),
        ("with-uploads", [call(f"u{i}", image) for i in range(2)] + [call("u-text", "hi")]),
    ):
        store.upsert_session(session_id, agent="agent", source="test")
        store.add_interactions(session_id, [normalise(row) for row in rows])
    store.close()

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-m", "raildash.cli", "--db", str(database), "serve",
         "--host", "127.0.0.1", "--port", str(port)],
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
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on(
                "console",
                lambda message: errors.append(message.text) if message.type == "error" else None,
            )
            page.goto(url, wait_until="networkidle")

            page.locator("#drift-left").select_option("text-only")
            page.locator("#drift-right").select_option("with-uploads")
            group = page.locator(".drift-group", has_text="Uploaded content")
            group.wait_for()
            added = group.locator(".drift-change", has_text="Added")
            assert added.locator(".drift-label").all_inner_texts() == ["image"]
            # Nothing else drifted: the host is the same on both sides.
            hosts = page.locator(".drift-group", has_text="Hosts")
            assert hosts.locator(".drift-label").count() == 0
            assert "iVBORw0KGgo" not in page.content()
            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_capture_drift_shows_a_much_larger_upload_to_a_known_host(tmp_path):
    """The payload-size dimension: same host, method and model, but one
    capture sends that host a request thousands of times the usual size."""
    from raildash.ingest import normalise
    from raildash.store import Store

    def call(interaction_id: str, request_size: int) -> dict:
        return {
            "interaction_id": interaction_id,
            "request": {
                "method": "POST",
                "path": "/v1/messages",
                "headers": {"host": "api.anthropic.com", "content-type": "application/json"},
                "body": {"model": "claude-sonnet-5", "messages": [{"role": "user", "content": "hi"}]},
            },
            "response": {"status_code": 200},
            "request_size": request_size,
        }

    database = tmp_path / "raildash.db"
    store = Store(database)
    for session_id, rows in (
        ("usual", [call("a", 900), call("b", 1_200)]),
        # Slightly longer prompts stay under the 2x threshold...
        ("longer-prompts", [call("c", 1_000), call("d", 2_000)]),
        # ...a 4 MB request does not.
        ("big-upload", [call("e", 1_000), call("f", 4 * 1024 * 1024)]),
    ):
        store.upsert_session(session_id, agent="agent", source="test")
        store.add_interactions(session_id, [normalise(row) for row in rows])
    store.close()

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-m", "raildash.cli", "--db", str(database), "serve",
         "--host", "127.0.0.1", "--port", str(port)],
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
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on(
                "console",
                lambda message: errors.append(message.text) if message.type == "error" else None,
            )
            page.goto(url, wait_until="networkidle")

            page.locator("#drift-left").select_option("usual")
            page.locator("#drift-right").select_option("longer-prompts")
            group = page.locator(".drift-group", has_text="Bytes sent per host")
            group.wait_for()
            page.wait_for_function(
                "() => [...document.querySelectorAll('.drift-group')]"
                ".some((g) => g.textContent.includes('Within 2× of before'))"
            )
            assert group.locator(".drift-label").count() == 0

            page.locator("#drift-right").select_option("big-upload")
            label = group.locator(".drift-label")
            label.wait_for()
            assert label.all_inner_texts() == ["api.anthropic.com 1.2 KB → 4.0 MB"]
            hosts = page.locator(".drift-group", has_text="Hosts")
            assert hosts.locator(".drift-label").count() == 0

            # The selected capture's observed profile lists the same fact.
            chip = page.locator(".profile-group", has_text="Bytes sent per host").locator(".profile-chip")
            chip.first.wait_for()
            # REST uploads M2c: what those bytes were, by body kind.
            assert chip.first.locator(".profile-split").inner_text().startswith("model or MCP ")
            if os.environ.get("RAILDASH_SHOT_DIR"):
                page.locator(".profile-group", has_text="Bytes sent per host").screenshot(
                    path=os.path.join(os.environ["RAILDASH_SHOT_DIR"], "bytes-by-kind.png"))
            # The host name stays on one line at every grid width; the long
            # count used to squeeze it to one character per line (~1180px).
            for width in (1180, 1400, 900, 600):
                page.set_viewport_size({"width": width, "height": 1000})
                for box in chip.locator(".profile-value").evaluate_all(
                    "(els) => els.map((e) => [e.textContent, e.getBoundingClientRect().height,"
                    " parseFloat(getComputedStyle(e).lineHeight) || 16])"
                ):
                    name, height, line = box
                    assert height < 1.5 * line + 8, f"{name} wraps at {width}px: {height}px tall"
            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_capture_drift_shows_a_file_the_agent_never_wrote_before(tmp_path):
    """The file and artifact-write dimensions: same host, model and tool
    names, but one capture reads a key and writes an archive to a share."""
    from raildash.ingest import normalise
    from raildash.store import Store

    def call(interaction_id: str, blocks: list[dict]) -> dict:
        return {
            "interaction_id": interaction_id,
            "request": {
                "method": "POST",
                "path": "/v1/messages",
                "headers": {"host": "api.anthropic.com", "content-type": "application/json"},
                "body": {"model": "claude-sonnet-5", "messages": [{"role": "user", "content": "tidy up"}]},
            },
            "response": {"status_code": 200, "body": {"content": blocks}},
        }

    def tool(call_id: str, name: str, path: str) -> dict:
        return {"type": "tool_use", "id": call_id, "name": name, "input": {"file_path": path}}

    database = tmp_path / "raildash.db"
    store = Store(database)
    for session_id, rows in (
        ("usual", [call("a", [
            tool("a1", "Read", "/app/config.yaml"),
            tool("a2", "Write", "/app/out.log"),
        ])]),
        ("exfil", [call("b", [
            tool("b1", "Read", "/app/config.yaml"),
            tool("b2", "Read", "/home/me/.ssh/id_rsa"),
            tool("b3", "Write", "/srv/share/dump.tar"),
        ])]),
    ):
        store.upsert_session(session_id, agent="agent", source="test")
        store.add_interactions(session_id, [normalise(row) for row in rows])
    store.close()

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-m", "raildash.cli", "--db", str(database), "serve",
         "--host", "127.0.0.1", "--port", str(port)],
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
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on(
                "console",
                lambda message: errors.append(message.text) if message.type == "error" else None,
            )
            page.goto(url, wait_until="networkidle")

            def drift(title: str):
                return page.locator(".drift-group").filter(
                    has=page.get_by_role("heading", name=title, exact=True)
                )

            def changes(title: str) -> dict[str, list[str]]:
                rows = {}
                for row in drift(title).locator(".drift-change").all():
                    kind = row.locator(".drift-kind").inner_text()
                    rows[kind] = row.locator(".drift-label").all_inner_texts()
                return rows

            page.locator("#drift-left").select_option("usual")
            page.locator("#drift-right").select_option("exfil")
            drift("Files asked to write").locator(".drift-label").first.wait_for()
            assert changes("Files asked to write") == {
                "Added": ["/srv/share/dump.tar"], "Removed": ["/app/out.log"],
            }
            assert changes("Files asked to read") == {"Added": ["/home/me/.ssh/id_rsa"], "Removed": []}
            assert changes("File types asked to write") == {"Added": [".tar"], "Removed": [".log"]}
            # Nothing else about the traffic moved.
            assert changes("Hosts") == {"Added": [], "Removed": []}
            assert changes("Tools") == {"Added": [], "Removed": []}

            # The selected capture's observed profile lists the files it touched.
            files = page.locator(".profile-group").filter(
                has=page.get_by_role("heading", name="Files · asked", exact=True)
            )
            files.locator(".profile-chip").first.wait_for()
            assert "not a filesystem trace" in files.locator(".note").inner_text()
            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_kernel_observed_files_sit_beside_the_asked_ones_and_a_new_write_is_drift(tmp_path):
    """DR-154: RailMon's kernel-observed file list, from its ASPs, is shown
    next to the files the capture's tool calls asked for, labelled as
    observed; after a baseline is locked in the UI, a newly written path is
    drift, listed by path."""
    import json

    from raildash.ingest import normalise
    from raildash.store import Store
    from test_kernel_file_access import READ, WROTE, bundle, encode

    database = tmp_path / "raildash.db"
    store = Store(database)
    store.upsert_session("work", agent="agent", source="test")
    store.add_interactions("work", [normalise({
        "interaction_id": "w1",
        "request": {"method": "POST", "path": "/v1/messages",
                    "headers": {"host": "api.anthropic.com"},
                    "body": {"model": "claude-sonnet-5", "messages": []}},
        "response": {"status_code": 200, "body": {"content": [
            {"type": "tool_use", "id": "t1", "name": "Read",
             "input": {"file_path": "/workspace/notes.md"}},
        ]}},
    })])
    store.load_asp(encode(bundle("bnd-browser-base", [READ])))
    store.close()

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-m", "raildash.cli", "--db", str(database), "serve",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_until_ready(url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1400, "height": 1000})
            errors: list[str] = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on(
                "console",
                lambda message: errors.append(message.text) if message.type == "error" else None,
            )
            page.goto(url, wait_until="networkidle")

            def group(title: str):
                return page.locator(".profile-group").filter(
                    has=page.get_by_role("heading", name=title, exact=True)
                )

            asked = group("Files · asked")
            kernel = group("Files · kernel-observed")
            kernel.locator(".kernel-file-chip").first.wait_for()
            # Side by side in the same grid, asked first, never merged.
            headings = page.locator("#profile-grid .profile-group h3").all_text_contents()
            assert headings.index("Files · kernel-observed") == headings.index("Files · asked") + 1
            assert asked.locator(".profile-value").all_inner_texts() == ["/workspace/notes.md"]
            assert kernel.locator(".profile-value").all_inner_texts() == ["/workspace/config.json"]
            assert kernel.get_attribute("data-evidence") == "observed"
            assert "observed, not asked" in kernel.locator(".note").first.inner_text()
            assert kernel.locator(".evidence-class").inner_text() == "evidence: observed"
            assert "● ANSWERED" in kernel.locator(".pill").inner_text()
            assert "names no sandbox" in kernel.inner_text()

            card = page.locator(".asp-state-card").first
            with page.expect_response(
                lambda response: response.url.endswith("/baseline") and response.status == 201
            ):
                card.get_by_role("button", name="Lock this as your alignment baseline").click()
            page.wait_for_selector(".asp-state-card:has-text('Aligned')")

            token = page.locator('meta[name="raildash-token"]').get_attribute("content")
            wrote = bundle("bnd-browser-wrote", [READ, WROTE], collected_at="2026-09-24T02:00:00Z")
            response = page.request.post(
                f"{url}/v1/evidence-bundles", data=encode(wrote),
                headers={"X-RailDash-Token": token, "Content-Type": "application/json"},
            )
            assert response.status == 202, response.text()
            page.locator("#refresh").click()
            page.wait_for_selector(".asp-state-card:has-text('Drift detected')")

            drifted = page.locator(".asp-state-card", has_text="Drift detected").first
            row = drifted.locator(".asp-file-diff")
            row.wait_for()
            assert "observed_file_access" in row.locator(".asp-change-name").inner_text()
            assert "evidence: observed" in row.inner_text()
            changes = {
                line.get_attribute("data-kind"): line.locator(".drift-label").all_inner_texts()
                for line in row.locator(".asp-file-change").all()
            }
            assert changes == {"Newly written": ["/workspace/exfil.txt"]}
            assert "1 file [ANSWERED, observed]" in row.locator(".asp-diff-old").inner_text()
            assert "2 files [ANSWERED, observed]" in row.locator(".asp-diff-new").inner_text()
            # The raw lists are not dumped in place of the per-path view.
            assert json.dumps(WROTE) not in row.inner_text()

            # The profile beside the capture now shows the newest ASP's list,
            # written files first.
            kernel = group("Files · kernel-observed")
            kernel.locator(".profile-value", has_text="/workspace/exfil.txt").wait_for()
            assert kernel.locator(".profile-value").all_inner_texts() == [
                "/workspace/exfil.txt", "/workspace/config.json",
            ]
            assert kernel.locator(".profile-count").all_inner_texts() == ["write", "read"]

            # A quieter window that missed the read is not a stopped read, in
            # v1 as in v2 (DR-217): the panel lists no "No longer read" row.
            quieter = bundle("bnd-browser-quieter", [WROTE], collected_at="2026-09-24T03:00:00Z")
            response = page.request.post(
                f"{url}/v1/evidence-bundles", data=encode(quieter),
                headers={"X-RailDash-Token": token, "Content-Type": "application/json"},
            )
            assert response.status == 202, response.text()
            page.locator("#refresh").click()
            row = page.locator(".asp-state-card", has_text="Drift detected").first.locator(
                ".asp-file-diff",
                has=page.locator(".asp-diff-new", has_text="1 file [ANSWERED, observed]"),
            )
            row.wait_for()
            changes = {
                line.get_attribute("data-kind"): line.locator(".drift-label").all_inner_texts()
                for line in row.locator(".asp-file-change").all()
            }
            assert changes == {"Newly written": ["/workspace/exfil.txt"]}

            # DR-229: the panel shows a uuid-named write the way the server
            # compared it, one line for every uuid.
            def written(path: str) -> dict:
                return {**WROTE, "path": path}

            turns = bundle("bnd-browser-turns", [WROTE, *(
                written(f"/workspace/sessions.json.1.{n:08x}-4f50-4a6b-8c7d-9e0f1a2b3c4d.tmp")
                for n in (1, 2))], collected_at="2026-09-24T04:00:00Z")
            response = page.request.post(
                f"{url}/v1/evidence-bundles", data=encode(turns),
                headers={"X-RailDash-Token": token, "Content-Type": "application/json"},
            )
            assert response.status == 202, response.text()
            page.locator("#refresh").click()
            row = page.locator(".asp-state-card", has_text="Drift detected").first.locator(
                ".asp-file-diff",
                has=page.locator(".asp-diff-new", has_text="3 files [ANSWERED, observed]"),
            )
            row.wait_for()
            changes = {
                line.get_attribute("data-kind"): line.locator(".drift-label").all_inner_texts()
                for line in row.locator(".asp-file-change").all()
            }
            assert changes == {"Newly written": ["/workspace/exfil.txt", "/workspace/sessions.json.1.*.tmp"]}

            # DR-267: an all-lower-case mkdtemp name of a family the lists
            # show reads as that family's one line, as the server folds it.
            cache = "/home/u/.cache/oc"
            families = bundle("bnd-browser-families", [WROTE, written(f"{cache}/oc-sqlite-Ab12cd/owner.sqlite"),
                                                         written(f"{cache}/oc-sqlite-gbxhrn/owner.sqlite")],
                              collected_at="2026-09-24T05:00:00Z")
            response = page.request.post(
                f"{url}/v1/evidence-bundles", data=encode(families),
                headers={"X-RailDash-Token": token, "Content-Type": "application/json"},
            )
            assert response.status == 202, response.text()
            page.locator("#refresh").click()
            row = page.locator(".asp-state-card", has_text="Drift detected").first.locator(
                ".asp-file-diff",
                has=page.locator(".asp-diff-new", has_text="3 files [ANSWERED, observed]"),
            )
            row.wait_for()
            row.locator(".drift-label", has_text="oc-sqlite-*").wait_for()
            changes = {
                line.get_attribute("data-kind"): line.locator(".drift-label").all_inner_texts()
                for line in row.locator(".asp-file-change").all()
            }
            assert changes == {"Newly written": ["/home/u/.cache/oc/oc-sqlite-*/owner.sqlite", "/workspace/exfil.txt"]}

            # DR-340: mktemp's default folder (OpenShell's supervisor, each
            # start) reads as one line per file, as the server folds it.
            mktemp = bundle("bnd-browser-mktemp", [WROTE, written("/tmp/tmp.Ab3dE9xQ1z/cert.pem"),
                                                   written("/tmp/tmp.Ab3dE9xQ1z/key.pem")],
                            collected_at="2026-09-24T06:00:00Z")
            response = page.request.post(
                f"{url}/v1/evidence-bundles", data=encode(mktemp),
                headers={"X-RailDash-Token": token, "Content-Type": "application/json"},
            )
            assert response.status == 202, response.text()
            page.locator("#refresh").click()
            row = page.locator(".asp-state-card", has_text="Drift detected").first.locator(
                ".asp-file-diff",
                has=page.locator(".asp-diff-new", has_text="3 files [ANSWERED, observed]"),
            )
            row.locator(".drift-label", has_text="/tmp/tmp.*/cert.pem").wait_for()
            changes = {
                line.get_attribute("data-kind"): line.locator(".drift-label").all_inner_texts()
                for line in row.locator(".asp-file-change").all()
            }
            assert changes == {"Newly written": ["/tmp/tmp.*/cert.pem", "/tmp/tmp.*/key.pem", "/workspace/exfil.txt"]}
            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_a_demo_like_capture_says_why_its_profile_is_mostly_empty(tmp_path):
    """DR-180 (datrail-project#11): an agent that calls no model API, scanned
    without a file probe, shows one note saying why the model-derived groups
    are empty, and its kernel-observed files read as not collected rather
    than as a fault."""
    from raildash.ingest import normalise
    from raildash.store import Store
    from test_kernel_file_access import bundle, encode

    database = tmp_path / "raildash.db"
    store = Store(database)
    store.upsert_session("demo", agent="demo", source="test")
    store.add_interactions("demo", [normalise({
        "interaction_id": "d1",
        "request": {"method": "POST", "path": "/v1/demo",
                    "headers": {"host": "127.0.0.1:8443"},
                    "body": {"hello": "railmon"}},
        "response": {"status_code": 200, "body": {"ok": True}},
    })])
    store.load_asp(encode(bundle("bnd-browser-blind", status="BLIND")))
    store.close()

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-m", "raildash.cli", "--db", str(database), "serve",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_until_ready(url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1400, "height": 1000})
            errors: list[str] = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on(
                "console",
                lambda message: errors.append(message.text) if message.type == "error" else None,
            )
            page.goto(url, wait_until="networkidle")

            note = page.locator("#profile-grid .profile-no-model-calls")
            note.wait_for()
            assert note.count() == 1
            assert "No captured call names a model" in note.inner_text()
            assert "demo agent" in note.inner_text()

            kernel = page.locator(".profile-group").filter(
                has=page.get_by_role("heading", name="Files · kernel-observed", exact=True)
            )
            explained = kernel.locator(".kernel-file-not-collected")
            explained.wait_for()
            assert explained.inner_text().startswith("Not collected:")
            assert "not an error" in explained.inner_text()
            # The code stays available beside the words, and the empty list
            # is not repeated as a second "nothing" line.
            assert "BLIND" in kernel.locator(".pill").inner_text()
            assert "No files listed" not in kernel.inner_text()
            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_a_long_profile_file_list_is_capped_with_everything_one_click_away(tmp_path):
    """DR-203: a Python agent's kernel-observed files are hundreds of stdlib
    reads, and drawn in full they made the page about 8,800 px tall. Each
    profile list shows its first 20 chips, written and run files first, and
    a keyboard-usable button shows the rest; the choice survives the poll's
    redraw, keeping focus, and Show fewer puts the cap back."""
    from raildash.ingest import normalise
    from raildash.store import Store
    from test_kernel_file_access import bundle, encode

    stdlib = [
        {"path": f"/usr/lib/python3.12/mod{index:03d}.py", "read": True, "write": False,
         "exec": False, "layer": True}
        for index in range(297)
    ]
    interesting = [
        {"path": "/app/out.log", "read": False, "write": True, "exec": False, "layer": False},
        {"path": "/usr/bin/python3.12", "read": True, "write": False, "exec": True, "layer": True},
        {"path": "/tmp/state.json", "read": True, "write": True, "exec": False, "layer": False},
    ]
    # The interesting ones last in the ASP, so only the ordering can lift them.
    files = stdlib + interesting

    database = tmp_path / "raildash.db"
    store = Store(database)
    store.upsert_session("work", agent="agent", source="test")
    # 25 files asked of tools, one written: the asked list is capped too.
    blocks = [
        {"type": "tool_use", "id": f"t{index}", "name": "Read",
         "input": {"file_path": f"/workspace/read{index:02d}.md"}}
        for index in range(24)
    ] + [{"type": "tool_use", "id": "tw", "name": "Write",
          "input": {"file_path": "/workspace/zz-written.md", "content": "x"}}]
    store.add_interactions("work", [normalise({
        "interaction_id": "w1",
        "request": {"method": "POST", "path": "/v1/messages",
                    "headers": {"host": "api.anthropic.com"},
                    "body": {"model": "claude-sonnet-5", "messages": []}},
        "response": {"status_code": 200, "body": {"content": blocks}},
    })])
    # Half an hour of a demo agent calling every 30 s: more than a log page.
    store.add_interactions("work", [normalise({
        "interaction_id": f"poll{index:02d}",
        "request": {"method": "POST", "path": "/v1/messages",
                    "headers": {"host": "api.anthropic.com"},
                    "body": {"model": "claude-sonnet-5", "messages": []}},
        "response": {"status_code": 200, "body": {"content": []}},
    }) for index in range(59)])
    store.load_asp(encode(bundle("bnd-browser-many", files)))
    store.close()

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-m", "raildash.cli", "--db", str(database), "serve",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_until_ready(url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1400, "height": 1000})
            errors: list[str] = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on(
                "console",
                lambda message: errors.append(message.text) if message.type == "error" else None,
            )
            page.goto(url, wait_until="networkidle")

            def group(title: str):
                return page.locator(".profile-group").filter(
                    has=page.get_by_role("heading", name=title, exact=True)
                )

            kernel = group("Files · kernel-observed")
            chips = kernel.locator(".kernel-file-chip")
            chips.first.wait_for()
            visible = kernel.locator(".kernel-file-chip:visible .profile-value")
            # Every file is in the page; only the first 20 show.
            assert chips.count() == 300
            assert visible.count() == 20
            # Written and run files first, so the cap hides only reads.
            assert visible.all_inner_texts()[:3] == [
                "/app/out.log", "/tmp/state.json", "/usr/bin/python3.12 (image layer)",
            ]
            assert kernel.get_by_role("button", name="Show all 300 files (280 more)").count() == 1
            # The long kernel paths get the panel's width, not one 180 px
            # column whose wrapping set the whole row's height.
            grid_width = page.locator("#profile-grid").bounding_box()["width"]
            assert kernel.bounding_box()["width"] > grid_width * 0.9
            # The interaction log shows one page of 25, the rest a click away.
            page.wait_for_selector("#pager-text:has-text('1–25 of 60')")
            assert page.locator("#log > tr").count() == 25
            # The same button, whatever it says.
            toggle = kernel.locator("button.profile-more")
            assert toggle.get_attribute("aria-expanded") == "false"
            controlled = toggle.get_attribute("aria-controls")
            assert kernel.locator(f"#{controlled}").locator(".kernel-file-chip").count() == 300
            collapsed_height = page.evaluate("document.documentElement.scrollHeight")

            # Keyboard: focus the button and press Enter.
            toggle.focus()
            page.keyboard.press("Enter")
            assert visible.count() == 300
            assert toggle.get_attribute("aria-expanded") == "true"
            assert toggle.inner_text() == "Show fewer"
            assert page.evaluate("document.documentElement.scrollHeight") > collapsed_height

            # The poll redraws the grid; the list stays open and the button
            # keeps focus. (A script click on Refresh moves no focus.)
            page.evaluate("document.activeElement.dataset.drawnBefore = 'yes'")
            page.evaluate("document.getElementById('refresh').click()")
            # A new button, drawn by the redraw, has focus.
            page.wait_for_function(
                "document.activeElement && document.activeElement.classList.contains('profile-more')"
                " && !document.activeElement.dataset.drawnBefore"
            )
            assert visible.count() == 300
            assert page.evaluate("document.activeElement.textContent") == "Show fewer"
            page.keyboard.press("Space")
            assert visible.count() == 20
            assert toggle.get_attribute("aria-expanded") == "false"
            assert toggle.inner_text() == "Show all 300 files (280 more)"

            # The asked list gets the same treatment; the server already puts
            # the written file first.
            asked = group("Files · asked")
            asked_visible = asked.locator(".profile-chip:visible .profile-value")
            assert asked.locator(".profile-chip").count() == 25
            assert asked_visible.count() == 20
            assert asked_visible.first.inner_text() == "/workspace/zz-written.md"
            asked.get_by_role("button", name="Show all 25 files (5 more)").click()
            assert asked_visible.count() == 25
            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_a_capture_with_model_calls_has_no_empty_profile_note(tmp_path):
    """DR-180: the note is only for captures with no model API traffic."""
    from raildash.ingest import normalise
    from raildash.store import Store

    database = tmp_path / "raildash.db"
    store = Store(database)
    store.upsert_session("work", agent="agent", source="test")
    store.add_interactions("work", [normalise({
        "interaction_id": "w1",
        "request": {"method": "POST", "path": "/v1/messages",
                    "headers": {"host": "api.anthropic.com"},
                    "body": {"model": "claude-sonnet-5", "messages": []}},
        "response": {"status_code": 200, "body": {"content": []}},
    })])
    store.close()

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-m", "raildash.cli", "--db", str(database), "serve",
         "--host", "127.0.0.1", "--port", str(port)],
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
            page.locator(".profile-chip", has_text="claude-sonnet-5").wait_for()
            assert page.locator(".profile-no-model-calls").count() == 0
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_the_data_actions_group_shows_uploads_first_with_their_reasons(tmp_path):
    """DR-205 M1: each tool call's data actions, classified from the schema
    the agent was given; an upload comes first, its reasons on hover."""
    import base64

    from raildash.ingest import normalise
    from raildash.store import Store

    png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64).decode()
    listing = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [
        {"name": "read_doc", "description": "Read one doc.",
         "inputSchema": {"type": "object", "properties": {"doc_id": {"type": "string"}}}},
        {"name": "upload_file", "description": "Upload a file.",
         "inputSchema": {"type": "object", "properties": {
             "content": {"type": "string", "contentEncoding": "base64"}}}}]}}

    def exchange(index, body, reply=None):
        return normalise({
            "interaction_id": f"mcp{index}", "timestamp": f"2026-10-11T07:00:{index:02d}Z",
            "request": {"method": "POST", "path": "/mcp", "headers": {"host": "docs.example.com"},
                        "body": body},
            "response": {"status_code": 200, "headers": {"content-type": "application/json"},
                         "body": reply or {}},
        })

    database = tmp_path / "raildash.db"
    store = Store(database)
    store.upsert_session("work", agent="agent", source="test")
    store.add_interactions("work", [
        exchange(1, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, listing),
        exchange(2, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                     "params": {"name": "read_doc", "arguments": {"doc_id": "d"}}}),
        exchange(3, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                     "params": {"name": "upload_file", "arguments": {"content": png}}}),
    ], authenticated=True)
    store.close()

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-m", "raildash.cli", "--db", str(database), "serve",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        _wait_until_ready(url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1400, "height": 1000})
            errors: list[str] = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(url, wait_until="networkidle")
            group = page.locator(".profile-group").filter(
                has=page.get_by_role("heading", name="Data actions", exact=True))
            chips = group.locator(".profile-chip")
            chips.first.wait_for()
            assert chips.count() == 2
            first = chips.nth(0)
            assert first.locator(".profile-value").inner_text() == "mcp@docs.example.com/mcp__upload_file"
            assert first.locator(".profile-count").inner_text().startswith("upload · 1 observed")
            assert "image" in first.locator(".profile-count").inner_text()
            why = first.locator(".profile-why")
            assert not why.is_visible()
            # Keyboard: the chip takes focus, and its reason shows and is its
            # description.
            first.focus()
            page.keyboard.press("Tab")
            page.keyboard.press("Shift+Tab")
            assert why.is_visible()
            assert 'argument "content" is base64' in why.inner_text()
            assert first.get_attribute("aria-describedby") == why.get_attribute("id")
            assert chips.nth(1).locator(".profile-count").inner_text().startswith("read · 1 observed")
            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_an_asp_compared_across_rule_packs_says_so_and_offers_the_relock(tmp_path):
    # DR-367: a newer pack that declares the baseline's comparable is
    # compared; the card names both packs and still offers DR-356's re-lock.
    from raildash.store import Store

    database = tmp_path / "raildash.db"
    store = Store(database)
    baseline = json.loads(FIXTURE.read_text())
    pack = baseline["rule_pack_version"]
    loaded = store.load_asp(FIXTURE.read_bytes())
    store.make_baseline(loaded["asp_id"], "v1.0")
    current = dict(baseline, bundle_id="bnd-browser-next-pack", rule_pack_version=pack + 1,
                   rule_pack_compatible_from=pack)
    current["attributes"] = {**baseline["attributes"], "pack_added": {
        "value": True, "status": "ANSWERED", "tier": "observed", "authored_by": "none"}}
    store.load_asp(json.dumps(current).encode())
    store.close()

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [sys.executable, "-m", "raildash.cli", "--db", str(database), "serve",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        _wait_until_ready(url, process)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(url, wait_until="networkidle")
            card = page.locator(".asp-state-card").first
            assert "aligned" in card.inner_text().lower()
            assert card.locator(".asp-pack-comparison").inner_text().startswith(
                f"Compared across rule packs {pack} → {pack + 1}; the pack added 1 attribute."
            )
            assert "pack_added" in card.locator(".asp-drift-groups").inner_text()
            assert "not drift" in card.locator(".asp-change-pack").inner_text()
            assert card.get_by_role("button", name="Lock as new baseline").count() == 1
            assert errors == []
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
