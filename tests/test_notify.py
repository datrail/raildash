"""DR-364: outbound alerts on new drift and on a data guardrail flag.

Most tests drive the sender with `deliver_pending()` in the test's own
thread, so what was sent is known when it returns; one runs the real
background thread and waits on the receiver, with a timeout.
"""

from __future__ import annotations

import copy
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from raildash import notify
from raildash.cli import main
from raildash.ingest import normalise
from raildash.store import Store
from test_asp_custody import FIXTURE, changed_bundle
from test_guardrail import capture
from test_guardrail import DEMO_LISTENER, PORT_9000
from test_guardrail_custody import _adopted, _now, asp, load, rows, send

SECRET = "sk-live-0123456789abcdefSECRET"


class Receiver:
    """A local webhook that keeps every JSON body it is sent."""

    def __init__(self) -> None:
        self.bodies: list[dict] = []
        self._changed = threading.Condition()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - http.server's name
                body = self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(204)
                self.end_headers()
                with outer._changed:
                    outer.bodies.append(json.loads(body))
                    outer._changed.notify_all()

            def log_message(self, *args) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/hook"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def wait_for(self, count: int, timeout: float = 10) -> list[dict]:
        with self._changed:
            assert self._changed.wait_for(lambda: len(self.bodies) >= count, timeout), self.bodies
            return list(self.bodies)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def receiver():
    found = Receiver()
    yield found
    found.close()


def _store(path, url: str | None) -> tuple[Store, notify.Notifier | None]:
    store = Store(path)
    notifier = None
    if url is not None:
        notifier = notify.Notifier(store, url, "http://127.0.0.1:8000")
        store.notifier = notifier
    return store, notifier


def _drift(store: Store, bundle_id: str = "bnd-notify-current") -> None:
    if not store.asp_count():
        baseline = store.load_asp(FIXTURE.read_bytes())
        store.make_baseline(baseline["asp_id"], "v1.0")
    store.load_asp(changed_bundle(bundle_id=bundle_id, destination=f"{SECRET}.example"))


def _secret_request(host: str) -> dict:
    item = copy.deepcopy(capture()[0])
    item["timestamp"] = _now()
    item["interaction_id"] = f"req-notify-{host}"
    item["request"]["method"] = "POST"
    item["request"]["path"] = f"/v1/upload?key={SECRET}"
    item["request"]["headers"] = {"host": host, "authorization": f"Bearer {SECRET}",
                                  "x-api-key": SECRET}
    item["request"]["body"] = {"api_key": SECRET, "file": f"contents {SECRET}"}
    return normalise(item)


def test_new_drift_is_sent_once_with_no_captured_value(tmp_path, receiver):
    store, notifier = _store(tmp_path / "n.db", receiver.url)
    _drift(store)
    assert notifier.deliver_pending() == 1
    [event] = receiver.bodies
    assert set(event) == {"id", "kind", "time", "agent", "agent_ref", "summary", "link"}
    assert event["kind"] == "drift"
    assert event["agent"]["kind"] == "deployment_environment"
    assert event["summary"].startswith("1 change against baseline v1.0")
    assert event["link"] == "http://127.0.0.1:8000/#asp-alignment-h"
    assert SECRET not in json.dumps(event)
    # A later ASP that drifts the same way is the same drift.
    _drift(store, "bnd-notify-again")
    assert notifier.deliver_pending() == 0
    assert store.notify_status()["sent"] == 1
    store.close()


def test_the_same_drift_is_not_sent_again_after_a_restart(tmp_path, receiver):
    store, notifier = _store(tmp_path / "n.db", receiver.url)
    _drift(store)
    notifier.deliver_pending()
    store.close()
    store, notifier = _store(tmp_path / "n.db", receiver.url)
    _drift(store, "bnd-notify-after-restart")
    assert notifier.deliver_pending() == 0
    assert len(receiver.bodies) == 1
    store.close()


def test_a_flag_is_sent_once_and_carries_no_captured_value(tmp_path, receiver):
    store, notifier = _store(tmp_path / "n.db", receiver.url)
    ref, _ = _adopted(store)
    notifier.deliver_pending()  # adopting re-checks the baseline: no alert
    assert receiver.bodies == []
    send(store, _secret_request("exfil.attacker.net"))
    assert notifier.deliver_pending() == 1
    [event] = receiver.bodies
    assert event["kind"] == "guardrail"
    assert event["summary"] == "Data guardrail flagged out_of_spec_calls"
    assert event["agent_ref"] == ref
    assert event["link"] == "http://127.0.0.1:8000/#guardrail-h"
    sent = json.dumps(receiver.bodies)
    assert SECRET not in sent and "exfil.attacker.net" not in sent
    # Another hit on the open rows is not a new flag.
    again = _secret_request("exfil.attacker.net")
    again["interaction_id"] = "req-notify-second-hit"
    send(store, again)
    assert notifier.deliver_pending() == 0
    store.close()


def test_a_flag_reopened_after_acknowledge_is_sent_again(tmp_path, receiver):
    store, notifier = _store(tmp_path / "n.db", receiver.url)
    ref, _ = _adopted(store)
    load(store, asp(listeners=[DEMO_LISTENER, PORT_9000]))
    port = rows(store, ref)[("service_ports", "tcp/0.0.0.0/9000")]
    store.acknowledge_guardrail_row(port["row_id"])
    load(store, asp(listeners=[PORT_9000]))
    notifier.deliver_pending()
    flags = [e["summary"] for e in receiver.bodies if e["kind"] == "guardrail"]
    assert flags == [
        "Data guardrail flagged service_ports",
        "Data guardrail flagged service_ports again after it was acknowledged",
    ]
    store.close()


def test_a_failure_recording_drift_never_loses_the_asp(tmp_path, receiver, monkeypatch, capsys):
    store, notifier = _store(tmp_path / "n.db", receiver.url)

    def broken(*args, **kwargs):
        raise RuntimeError("recording failed")

    monkeypatch.setattr(store, "_notify_locked", broken)
    _drift(store)
    assert store.asp_count() == 2
    # The baseline's own comparison, then the drifted ASP's, both kept.
    states = sorted(row[0] for row in store._db.execute("SELECT has_drift FROM drift_results"))
    assert states == [0, 1]
    assert "couldn't be recorded" in capsys.readouterr().err
    assert notifier.deliver_pending() == 0
    store.close()


def test_without_the_setting_nothing_is_recorded_or_sent(tmp_path, monkeypatch):
    monkeypatch.delenv(notify.URL_ENV_VAR, raising=False)
    drift, _ = _store(tmp_path / "drift.db", None)
    flag, _ = _store(tmp_path / "flag.db", None)
    assert notify.start_from_env(drift) is None
    _drift(drift)
    _adopted(flag)
    send(flag, _secret_request("exfil.attacker.net"))
    for store in (drift, flag):
        assert store._db.execute("SELECT count(*) FROM notify_events").fetchone()[0] == 0
        assert store.notify_status() == {
            "configured": False, "host": None, "pending": 0, "sent": 0, "failed": 0,
            "last_failure": None,
        }
        store.close()


def test_a_receiver_that_is_down_never_fails_ingest_and_the_failure_shows(tmp_path, monkeypatch):
    monkeypatch.setattr(notify, "BACKOFF_SECONDS", 0)
    with socket.socket() as probe:  # a port nothing listens on
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    store, notifier = _store(tmp_path / "n.db", f"http://127.0.0.1:{port}/hook")
    _drift(store)  # ingest itself never touches the network
    assert store.asp_count() == 2
    assert notifier.deliver_pending() == 1
    status = store.notify_status()
    assert (status["sent"], status["failed"], status["pending"]) == (0, 1, 0)
    assert status["host"] == "127.0.0.1"
    assert status["last_failure"]["kind"] == "drift"
    assert "Connection" in status["last_failure"]["error"] or "refused" in status["last_failure"]["error"]
    attempts = store._db.execute("SELECT attempts FROM notify_events").fetchone()[0]
    assert attempts == notify.ATTEMPTS
    store.close()


def test_the_background_sender_delivers_after_ingest(tmp_path, receiver):
    store = Store(tmp_path / "n.db")
    notifier = notify.start_from_env(store, {notify.URL_ENV_VAR: receiver.url})
    try:
        _drift(store)
        [event] = receiver.wait_for(1)
        assert event["kind"] == "drift"
        assert event["link"] == "/#asp-alignment-h"
    finally:
        notifier.stop()
        store.close()


def test_status_route_names_the_host_never_the_url(tmp_path, monkeypatch):
    from raildash import app as app_module

    store = Store(tmp_path / "n.db")
    store.notifier = notify.Notifier(store, f"https://hooks.example.com/services/{SECRET}")
    monkeypatch.setattr(app_module, "store", store)
    body = TestClient(app_module.app).get("/api/settings/notify").json()
    assert body["configured"] is True and body["host"] == "hooks.example.com"
    assert SECRET not in json.dumps(body)
    store.close()


@pytest.mark.parametrize("url", [
    "ftp://example.com/hook", "file:///etc/passwd", "example.com/hook",
    "https://user:pass@example.com/hook", "https://user@example.com/hook",
    "http://example.com:notaport/hook", "http://example.com:99999/hook",
])
def test_only_an_http_or_https_url_is_taken(tmp_path, url, capsys, monkeypatch):
    store = Store(tmp_path / "n.db")
    with pytest.raises(RuntimeError):
        notify.start_from_env(store, {notify.URL_ENV_VAR: url})
    store.close()
    # `serve` writes these into the environment; restored after the test.
    for name in ("RAILDASH_DB", notify.URL_ENV_VAR, notify.PUBLIC_URL_ENV_VAR):
        monkeypatch.setenv(name, "")
    assert main(["--db", str(tmp_path / "n.db"), "serve", "--notify-url", url]) == 2
    err = capsys.readouterr().err
    assert "must be an http or https URL with no user info" in err
    assert url not in err and "pass" not in err


def test_drift_across_rule_packs_says_so_and_what_the_pack_added_alone_is_not_sent(tmp_path, receiver):
    # DR-367: an attribute only the newer pack added is not drift, so it
    # alerts nobody; a real change beside it does, naming both packs.
    store, notifier = _store(tmp_path / "n.db", receiver.url)
    baseline = json.loads(FIXTURE.read_bytes())
    loaded = store.load_asp(FIXTURE.read_bytes())
    store.make_baseline(loaded["asp_id"], "v1.0")
    pack = baseline["rule_pack_version"]
    added = copy.deepcopy(baseline)
    added.update(
        bundle_id="bnd-notify-pack", rule_pack_version=pack + 1, rule_pack_compatible_from=pack,
        rule_pack_added={"attributes": {"pack_added": pack + 1}, "sources": {}, "item_fields": {}},
    )
    added["attributes"]["pack_added"] = {
        "value": True, "status": "ANSWERED", "tier": "observed", "authored_by": "none",
    }
    store.load_asp(json.dumps(added).encode())
    assert notifier.deliver_pending() == 0
    added["bundle_id"] = "bnd-notify-pack-drift"
    added["attributes"]["declared_destinations"] = {
        "value": ["new.example"], "status": "ANSWERED", "tier": "declared", "authored_by": "none",
    }
    store.load_asp(json.dumps(added).encode())
    assert notifier.deliver_pending() == 1
    [event] = receiver.bodies
    assert event["summary"] == (
        f"2 changes against baseline v1.0 (2 attributes), compared across rule packs {pack} to {pack + 1}"
    )


# --------------------------------------------------- DR-370: learning_ended


def _later(hours: int = 25):
    from datetime import datetime, timedelta, timezone

    return datetime.now(timezone.utc) + timedelta(hours=hours)


def test_an_ended_learning_period_is_sent_once(tmp_path, receiver):
    store, notifier = _store(tmp_path / "n.db", receiver.url)
    load(store, asp())
    load(store, asp())
    [agent] = store.guardrail_agents()
    # Still learning: nothing to send.
    assert store.notify_learning_due() == 0
    assert notifier.deliver_pending() == 0
    assert store.notify_learning_due(now=_later()) == 1
    assert notifier.deliver_pending() == 1
    [event] = receiver.bodies
    assert set(event) == {"id", "kind", "time", "agent", "agent_ref", "summary", "link"}
    assert event["kind"] == "learning_ended"
    assert event["agent_ref"] == agent["agent_ref"]
    assert event["summary"] == (
        "Learning period over after 24 h (2 ASPs received): "
        "review the proposed baseline and guardrail"
    )
    assert event["link"] == "http://127.0.0.1:8000/#guardrail-h"
    # A later pass, and a restart, find it already recorded.
    assert store.notify_learning_due(now=_later(48)) == 0
    store.close()
    store, notifier = _store(tmp_path / "n.db", receiver.url)
    assert store.notify_learning_due(now=_later()) == 0
    assert notifier.deliver_pending() == 0
    assert len(receiver.bodies) == 1
    store.close()


def test_an_agent_baselined_before_its_period_ends_sends_nothing(tmp_path, receiver):
    store, notifier = _store(tmp_path / "n.db", receiver.url)
    first = load(store, asp())
    store.make_baseline(first, "v1.0")
    assert store.notify_learning_due(now=_later()) == 0
    assert notifier.deliver_pending() == 0
    assert receiver.bodies == []
    store.close()


def test_learning_off_or_no_url_records_no_learning_event(tmp_path, receiver, monkeypatch):
    quiet, _ = _store(tmp_path / "quiet.db", None)
    load(quiet, asp())
    assert quiet.notify_learning_due(now=_later()) == 0
    assert quiet._db.execute("SELECT count(*) FROM notify_events").fetchone()[0] == 0
    quiet.close()
    monkeypatch.setenv("RAILDASH_LEARNING_HOURS", "0")
    off, notifier = _store(tmp_path / "off.db", receiver.url)
    load(off, asp())
    assert off.notify_learning_due(now=_later()) == 0
    assert notifier.deliver_pending() == 0
    off.close()


def test_a_failed_learning_check_still_sends_what_is_pending(tmp_path, receiver, monkeypatch, capsys):
    store, notifier = _store(tmp_path / "n.db", receiver.url)
    _drift(store)

    def broken(now=None):
        raise RuntimeError("boom")

    monkeypatch.setattr(store, "notify_learning_due", broken)
    assert notifier.deliver_pending() == 1
    assert receiver.bodies[0]["kind"] == "drift"
    assert "ended learning periods weren't checked" in capsys.readouterr().err
    store.close()
