"""DR-365: RailDash fetches the capture plan from Rail Center by itself, as
datrail/railguard's proxy polls it. Rail Center is a local HTTP server here.
"""

from __future__ import annotations

import functools
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from raildash import app as app_module
from raildash import rail_center_plan as rcp
from raildash.store import Store
from test_capture_plan import PLAN, PLAN_RAW, plan_with

TOKEN = "proxy-token_ABC123"
OTHER_HASH = "sha256:" + "1" * 64


class RailCenter:
    """Answers each `GET /v1/capture-plan` with the next of `answers`
    (the last repeats): `(status, body)`, or `("sleep", seconds)`."""

    def __init__(self) -> None:
        self.answers: list[tuple] = [(204, b"")]
        self.requests: list[dict] = []
        center = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                center.requests.append({"path": self.path, "headers": dict(self.headers)})
                answer = center.answers.pop(0) if len(center.answers) > 1 else center.answers[0]
                if answer[0] in ("trickle-head", "trickle-body"):
                    center.trickle(self, *answer)
                    return
                if answer[0] == "sleep":
                    time.sleep(answer[1])
                    answer = (200, PLAN_RAW)
                status, body = answer
                self.send_response(status)
                if status == 302:
                    self.send_header("Location", "http://elsewhere.example/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

            def log_message(self, *args) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def answer(self, *answers: tuple) -> None:
        self.answers = list(answers)

    @staticmethod
    def trickle(handler: BaseHTTPRequestHandler, how: str, every: float) -> None:
        """One byte every `every` seconds, of the headers or of the body,
        each wait shorter than the fetch's silence."""
        head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(PLAN_RAW)}\r\n\r\n".encode()
        if how == "trickle-body":
            handler.wfile.write(head)
            handler.wfile.flush()
            head, rest = b"", PLAN_RAW
        else:
            rest = head + PLAN_RAW
            head = b""
        try:
            for byte in rest:
                handler.wfile.write(bytes([byte]))
                handler.wfile.flush()
                time.sleep(every)
        except OSError:
            pass


@pytest.fixture
def center():
    served = RailCenter()
    yield served
    served.server.shutdown()
    served.server.server_close()


@pytest.fixture
def store(tmp_path):
    db = Store(tmp_path / "rc.db")
    yield db
    db.close()


@pytest.fixture
def token_file(tmp_path):
    path = tmp_path / "rc.token"
    path.write_text(TOKEN + "\n")
    return path


def env(center: RailCenter, token_file, **extra) -> dict:
    return {"RAILDASH_RC_URL": center.url + "/", "RAILDASH_RC_TOKEN_FILE": str(token_file),
            "RAILDASH_RC_HOST_ID": "host-1", "RAILDASH_RC_SANDBOX_NAME": "agent-1", **extra}


def source(store, center, token_file, **extra) -> rcp.CapturePlanSource:
    settings = rcp.SourceSettings.from_env(env(center, token_file, **extra))
    return rcp.CapturePlanSource(store, settings, jitter=lambda: 1.0)


def approx(seconds: float):
    """A wait: the interval is counted from the fetch's start, so the fetch's
    own time comes off it."""
    return pytest.approx(seconds, abs=1)


def body(**changes) -> bytes:
    return json.dumps(plan_with(**changes)).encode()


# ------------------------------------------------------------------ settings


def test_nothing_set_is_no_source(tmp_path):
    assert rcp.SourceSettings.from_env({}) is None


@pytest.mark.parametrize("url, why", [
    ("ftp://rc.example", "http:// or https://"),
    ("https://user:pw@rc.example", "user-info"),
    ("https://token@rc.example", "user-info"),
    ("https://rc.example/?host_id=x", "query"),
    ("https://rc.example/#x", "fragment"),
    ("https:///v1", "no host"),
])
def test_a_url_that_cant_be_used_stops_the_start(url, why, token_file):
    with pytest.raises(rcp.SourceConfigError, match=why):
        rcp.SourceSettings.from_env({"RAILDASH_RC_URL": url, "RAILDASH_RC_TOKEN_FILE": str(token_file),
                                     "RAILDASH_RC_HOST_ID": "h", "RAILDASH_RC_SANDBOX_NAME": "s"})


def test_other_settings_that_cant_be_used_stop_the_start(tmp_path, token_file):
    base = {"RAILDASH_RC_URL": "https://rc.example", "RAILDASH_RC_TOKEN_FILE": str(token_file),
            "RAILDASH_RC_HOST_ID": "h", "RAILDASH_RC_SANDBOX_NAME": "s"}
    with pytest.raises(rcp.SourceConfigError, match="without RAILDASH_RC_URL"):
        rcp.SourceSettings.from_env({"RAILDASH_RC_HOST_ID": "h"})
    with pytest.raises(rcp.SourceConfigError, match="RAILDASH_RC_SANDBOX_NAME isn't"):
        rcp.SourceSettings.from_env({**base, "RAILDASH_RC_SANDBOX_NAME": ""})
    with pytest.raises(rcp.SourceConfigError, match="can't be read"):
        rcp.SourceSettings.from_env({**base, "RAILDASH_RC_TOKEN_FILE": str(tmp_path / "missing")})
    spaced = tmp_path / "spaced"
    spaced.write_text("two words")
    with pytest.raises(rcp.SourceConfigError, match="one token"):
        rcp.SourceSettings.from_env({**base, "RAILDASH_RC_TOKEN_FILE": str(spaced)})
    for interval in ("4", "86401", "1.5", "x"):
        with pytest.raises(rcp.SourceConfigError, match="whole seconds"):
            rcp.SourceSettings.from_env({**base, "RAILDASH_RC_PLAN_INTERVAL": interval})
    settings = rcp.SourceSettings.from_env({**base, "RAILDASH_RC_URL": "https://rc.example:8443/api/"})
    assert (settings.url, settings.host, settings.interval) == ("https://rc.example:8443/api", "rc.example:8443", 300)
    assert TOKEN not in repr(settings) and settings.token == TOKEN


# ------------------------------------------------------------------ fetching


def test_a_new_plan_is_imported_with_the_token_as_a_bearer_and_the_view_shows_the_host(store, center, token_file):
    center.answer((200, PLAN_RAW))
    fetcher = source(store, center, token_file)
    assert fetcher.run_once() == approx(300)
    assert store.capture_plan_view()["plan"]["content_hash"] == PLAN["content_hash"]
    assert store.capture_plan_origin() == rcp.ORIGIN
    sent = center.requests[0]
    assert urlsplit(sent["path"]).path == "/v1/capture-plan"
    assert parse_qs(urlsplit(sent["path"]).query) == {"host_id": ["host-1"], "sandbox_name": ["agent-1"]}
    assert sent["headers"]["Authorization"] == f"Bearer {TOKEN}"
    assert sent["headers"]["Cache-Control"] == "no-cache"
    view = fetcher.view()
    assert view["host"] == center.url.removeprefix("http://")
    assert view["plan_from_source"] and view["checked_at"] and view["changed_at"] and view["last_error"] is None
    shown = json.dumps(view)
    assert TOKEN not in shown and "sandbox_name=" not in shown


def test_the_same_content_hash_isnt_imported_again_and_a_new_one_replaces_it(store, center, token_file):
    center.answer((200, PLAN_RAW))
    fetcher = source(store, center, token_file)
    fetcher.run_once()
    first = store.capture_plan_view()["plan"]["imported_at"]
    # The same hash is the plan held, whatever else the body says.
    center.answer((200, body(plan_version=99)))
    fetcher.run_once()
    assert store.capture_plan_view()["plan"]["imported_at"] == first
    assert store.capture_plan_view()["plan"]["plan_version"] == PLAN["plan_version"]
    center.answer((200, body(content_hash=OTHER_HASH, plan_version=4)))
    fetcher.run_once()
    held = store.capture_plan_view()["plan"]
    assert (held["content_hash"], held["plan_version"]) == (OTHER_HASH, 4)
    assert len(center.requests) == 3


def test_a_204_removes_rail_centers_plan_and_keeps_one_imported_by_hand(store, center, token_file):
    center.answer((200, PLAN_RAW))
    fetcher = source(store, center, token_file)
    fetcher.run_once()
    center.answer((204, b""))
    assert fetcher.run_once() == approx(300)
    assert store.capture_plan_view() == {"plan": None}
    view = fetcher.view()
    assert view["no_plan"] and view["changed_at"] and view["last_error"] is None
    store.import_capture_plan(PLAN_RAW)
    assert store.capture_plan_origin() is None
    fetcher.run_once()
    assert store.capture_plan_view()["plan"]["content_hash"] == PLAN["content_hash"]
    assert not fetcher.view()["plan_from_source"]
    # Rail Center's next different plan replaces the one imported by hand.
    center.answer((200, body(content_hash=OTHER_HASH)))
    fetcher.run_once()
    assert store.capture_plan_view()["plan"]["content_hash"] == OTHER_HASH
    assert fetcher.view()["plan_from_source"]


@pytest.mark.parametrize("answer, said, wait_held, wait_none", [
    ((500, b"oops"), "answered 500", 5, 5),
    ((429, b""), "answered 429", 5, 5),
    ((401, b""), "refused the credential (401)", 300, 5),
    ((403, b""), "refused the credential (403)", 300, 5),
    ((302, b""), "answered 302", 300, 5),
    ((200, b"not json"), "isn't JSON", 300, 5),
    ((200, json.dumps(plan_with(content_hash="sha256:ABC")).encode()), "content_hash isn't", 300, 5),
    ((200, json.dumps(plan_with(content_hash=OTHER_HASH, agent={"host_id": "host-2", "sandbox_name": "agent-1"}))
      .encode()), "names another agent", 300, 5),
])
def test_a_failed_fetch_is_the_last_error_and_keeps_the_plan_held(store, center, token_file, answer, said,
                                                                   wait_held, wait_none):
    fetcher = source(store, center, token_file)
    center.answer(answer)
    assert fetcher.run_once() == approx(wait_none)
    assert said in fetcher.view()["last_error"] and store.capture_plan_view() == {"plan": None}
    center.answer((200, PLAN_RAW))
    fetcher.run_once()
    assert fetcher.view()["last_error"] is None
    center.answer(answer)
    assert fetcher.run_once() == approx(wait_held)
    view = fetcher.view()
    assert said in view["last_error"] and view["error_at"]
    assert store.capture_plan_view()["plan"]["content_hash"] == PLAN["content_hash"]
    assert TOKEN not in json.dumps(view)


def test_failures_that_may_pass_back_off_doubling_to_the_interval(store, center, token_file):
    center.answer((503, b""))
    fetcher = source(store, center, token_file, RAILDASH_RC_PLAN_INTERVAL="60")
    assert [fetcher.run_once() for _ in range(6)] == [5, 10, 20, 40, 60, 60]  # backoff: no fetch time taken off
    center.answer((204, b""))
    assert fetcher.run_once() == approx(60)


def test_a_silent_rail_center_is_a_failure_that_may_pass(store, center, token_file, monkeypatch):
    monkeypatch.setattr(rcp, "SILENCE", 0.2)
    center.answer(("sleep", 1.0))
    fetcher = source(store, center, token_file)
    assert fetcher.run_once() == approx(5)
    assert "couldn't be reached" in fetcher.view()["last_error"]
    assert store.capture_plan_view() == {"plan": None}


@pytest.mark.parametrize("how", ["trickle-head", "trickle-body"])
def test_a_trickle_is_cut_at_the_deadline(store, center, token_file, how):
    """Each byte comes well within the silence allowed, and the fetch still
    ends at its deadline, for the headers and for the body alike."""
    center.answer((how, 0.1))
    settings = rcp.SourceSettings.from_env(env(center, token_file))
    fetcher = rcp.CapturePlanSource(store, settings, jitter=lambda: 1.0,
                                    fetch=functools.partial(rcp.fetch, deadline=1.0, silence=0.5))
    started = time.monotonic()
    assert fetcher.run_once() == approx(5)
    assert time.monotonic() - started < 5  # the whole answer would take far longer
    assert "past its 1 s deadline" in fetcher.view()["last_error"]
    assert store.capture_plan_view() == {"plan": None}


def test_a_plan_removed_by_hand_during_a_fetch_comes_back(store, center, token_file):
    center.answer((200, PLAN_RAW))
    fetcher = source(store, center, token_file)
    fetcher.run_once()

    def removed_meanwhile(settings):
        store.remove_capture_plan()
        return rcp.fetch(settings)

    fetcher._fetch = removed_meanwhile  # noqa: SLF001
    fetcher.run_once()
    assert store.capture_plan_view()["plan"]["content_hash"] == PLAN["content_hash"]
    assert fetcher.view()["plan_from_source"]


def test_a_plan_the_parser_refuses_is_kept_out(store, center, token_file):
    center.answer((200, PLAN_RAW))
    fetcher = source(store, center, token_file)
    fetcher.run_once()
    center.answer((200, body(content_hash=OTHER_HASH, schema_version="2.0")))
    assert fetcher.run_once() == approx(300)
    view = fetcher.view()
    assert "was refused" in view["last_error"] and "schema_version 2.0" in view["last_error"]
    assert store.capture_plan_view()["plan"]["content_hash"] == PLAN["content_hash"]
    assert view["plan_from_source"]


def test_a_body_past_the_bound_isnt_read(store, center, token_file, monkeypatch):
    monkeypatch.setattr(rcp.capture_plan, "MAX_PLAN_BYTES", 64)
    center.answer((200, PLAN_RAW))
    fetcher = source(store, center, token_file)
    fetcher.run_once()
    assert "past the 64 bytes" in fetcher.view()["last_error"]
    assert store.capture_plan_view() == {"plan": None}


def test_the_thread_fetches_at_start_and_stops(store, center, token_file):
    center.answer((200, PLAN_RAW))
    fetcher = source(store, center, token_file)
    fetcher.start()
    deadline = time.monotonic() + 5
    while store.capture_plan_view()["plan"] is None and time.monotonic() < deadline:
        time.sleep(0.02)
    fetcher.stop()
    assert store.capture_plan_view()["plan"] is not None
    assert fetcher._thread is None  # noqa: SLF001


# ------------------------------------------------------------------ the app


def test_unconfigured_starts_nothing_and_the_view_is_unchanged(tmp_path, monkeypatch):
    db = Store(tmp_path / "app.db")
    monkeypatch.setattr(app_module, "store", db)
    monkeypatch.setattr(app_module, "RAIL_CENTER_PLAN", None)
    before = {t.name for t in threading.enumerate()}
    with TestClient(app_module.app) as client:
        assert app_module.capture_plan_source is None
        assert "raildash-capture-plan" not in {t.name for t in threading.enumerate()} - before
        shown = client.get("/api/capture-plan", headers={"X-RailDash-Token": app_module.LOCAL_TOKEN})
        assert shown.json() == {"plan": None}
    db.close()


def test_configured_the_app_fetches_and_shows_the_source(tmp_path, monkeypatch, center, token_file):
    db = Store(tmp_path / "app.db")
    monkeypatch.setattr(app_module, "store", db)
    monkeypatch.setattr(app_module, "RAIL_CENTER_PLAN", rcp.SourceSettings.from_env(env(center, token_file)))
    center.answer((200, PLAN_RAW))
    headers = {"X-RailDash-Token": app_module.LOCAL_TOKEN}
    with TestClient(app_module.app) as client:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            shown = client.get("/api/capture-plan", headers=headers).json()
            if shown["plan"] is not None:
                break
            time.sleep(0.02)
        assert shown["plan"]["content_hash"] == PLAN["content_hash"]
        assert shown["source"]["host"] == center.url.removeprefix("http://")
        assert shown["source"]["plan_from_source"] and TOKEN not in json.dumps(shown)
    assert app_module.capture_plan_source is None
    db.close()
