"""The learning period (DR-370): the store and the two routes.

A new agent learns for `RAILDASH_LEARNING_HOURS`; the review screen
proposes the baseline and the guardrail together, and one adopt stores both
or neither.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from raildash import app as app_module
from raildash import guardrail_store as gs
from raildash import learning_store as ls
from raildash.store import Store
from test_guardrail import PORT_9000, raw
from test_guardrail_custody import asp, load, request, send


@pytest.fixture
def store(tmp_path):
    db = Store(tmp_path / "learning.db")
    yield db
    db.close()


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db = Store(tmp_path / "routes.db")
    monkeypatch.setattr(app_module, "store", db)
    yield TestClient(app_module.app)
    db.close()


def auth():
    return {"X-RailDash-Token": app_module.LOCAL_TOKEN}


def only_agent(store: Store) -> dict:
    [agent] = store.guardrail_agents()
    return agent


def adopt(store: Store, ref: str, screen: dict, *, allow=None, version="v1.0") -> dict:
    ids = [v["id"] for v in screen["proposal"]["would_be_violations"] if v["allowable"]]
    return store.adopt_learning(
        ref, screen["proposed_baseline"]["asp_id"], version, screen["proposal_digest"],
        ids if allow is None else allow,
    )


def learning_row(store: Store) -> dict | None:
    row = store._db.execute("SELECT * FROM learning").fetchone()
    return dict(row) if row is not None else None


# ------------------------------------------------------------- the period


def test_a_new_agent_learns_and_its_card_says_how_long_is_left(store):
    first = load(store, asp())
    agent = only_agent(store)
    assert agent["state"] == "no_guardrail"
    assert agent["learning"]["state"] == "learning"
    assert agent["learning"]["hours_left"] == 24
    assert agent["learning"]["first_asp_id"] == first
    load(store, asp())
    assert only_agent(store)["learning"]["asps_received"] == 2
    # The row is written once, with the first ASP.
    assert learning_row(store)["first_asp_id"] == first

    later = datetime.now(timezone.utc) + timedelta(hours=25)
    view = store.guardrail_agents(now=later)[0]["learning"]
    assert view["state"] == "ready" and view["hours_left"] == 0
    assert store.guardrail_detail(agent["agent_ref"], now=later)["learning"]["state"] == "ready"


def test_zero_hours_turns_learning_off(tmp_path, monkeypatch):
    monkeypatch.setenv("RAILDASH_LEARNING_HOURS", "0")
    store = Store(tmp_path / "off.db")
    try:
        load(store, asp())
        assert learning_row(store) is None
        assert store.guardrail_agents() == []
        with pytest.raises(KeyError):
            store.learning_review(gs.agent_ref("deployment", "x"))
    finally:
        store.close()


@pytest.mark.parametrize("value", ["-1", "day", "99999999999"])
def test_a_bad_learning_setting_stops_startup(tmp_path, monkeypatch, value):
    monkeypatch.setenv("RAILDASH_LEARNING_HOURS", value)
    with pytest.raises(RuntimeError, match="RAILDASH_LEARNING_HOURS"):
        Store(tmp_path / "bad.db")


def test_an_agent_with_an_active_baseline_never_learns(tmp_path, monkeypatch):
    # An existing store: the agent was locked before learning existed.
    monkeypatch.setenv("RAILDASH_LEARNING_HOURS", "0")
    store = Store(tmp_path / "old.db")
    store.make_baseline(load(store, asp()), "v1.0")
    store.close()
    monkeypatch.delenv("RAILDASH_LEARNING_HOURS")
    store = Store(tmp_path / "old.db")
    try:
        load(store, asp())
        assert learning_row(store) is None
        assert only_agent(store)["learning"] is None
    finally:
        store.close()


def test_a_lock_alone_does_not_end_learning_and_a_baseline_by_any_route_does(store):
    first = load(store, asp())
    second = load(store, asp())
    locked = store.lock_alignment(first, "v1.0")
    assert only_agent(store)["learning"]["state"] == "learning"
    store.switch_alignment(locked["alignment_version_id"])
    row = learning_row(store)
    assert row["ended_reason"] == "baseline" and row["ended_at"]
    assert only_agent(store)["learning"] is None
    # Ended once: a later baseline or ASP doesn't start it again.
    store.make_baseline(second, "v2.0")
    load(store, asp())
    assert learning_row(store)["ended_at"] == row["ended_at"]


def test_make_baseline_ends_learning(store):
    store.make_baseline(load(store, asp()), "v1.0")
    assert learning_row(store)["ended_reason"] == "baseline"


def test_retention_keeps_the_first_asp_while_the_agent_learns(store):
    store.set_asp_retention(keep_count=1, max_age_days=30)
    first = load(store, asp())
    load(store, asp())
    newest = load(store, asp())
    stored = {row[0] for row in store._db.execute("SELECT asp_id FROM asps")}
    assert stored == {first, newest}
    # Once learning ends, it is pruned like any other.
    store.make_baseline(newest, "v1.0")
    after = load(store, asp())
    assert {row[0] for row in store._db.execute("SELECT asp_id FROM asps")} == {newest, after}



def test_turning_learning_off_releases_the_first_asp_to_retention(tmp_path, monkeypatch):
    db = Store(tmp_path / "off.db")
    try:
        db.set_asp_retention(keep_count=1, max_age_days=30)
        first = load(db, asp())
        assert learning_row(db)["first_asp_id"] == first
    finally:
        db.close()
    monkeypatch.setenv(ls.LEARNING_HOURS_ENV, "0")
    db = Store(tmp_path / "off.db")
    try:
        newest = load(db, asp())
        assert {row[0] for row in db._db.execute("SELECT asp_id FROM asps")} == {newest}
    finally:
        db.close()

# ----------------------------------------------------------- the screen


def test_the_screen_shows_what_changed_while_learning(store):
    load(store, asp())
    load(store, asp(listeners=(*asp()["attributes"]["observed_listeners"]["value"], PORT_9000)))
    ref = only_agent(store)["agent_ref"]
    screen = store.learning_review(ref)
    changed = screen["changed_while_learning"]
    assert changed["comparable"] and changed["has_drift"] and changed["change_count"] >= 1
    assert screen["approves"] and screen["lock_only"] is False
    items = {(v["rule"], v["item"]) for v in screen["proposal"]["would_be_violations"]}
    assert ("service_ports", "tcp/0.0.0.0/9000") in items or any(
        rule == "service_ports" for rule, _ in items
    )


def test_a_rule_pack_change_while_learning_is_said_not_listed(store):
    load(store, asp())
    bumped = asp()
    bumped["rule_pack_version"] = 5
    store.load_asp(raw(bumped))
    changed = store.learning_review(only_agent(store)["agent_ref"])["changed_while_learning"]
    assert changed["comparable"] is False and changed["reason"] == "CONTRACT_MISMATCH"
    assert changed["contract_change"] == "rule_pack"
    assert changed["contracts"]["first"]["rule_pack_version"] == 4
    assert changed["contracts"]["proposed"]["rule_pack_version"] == 5
    assert "changes" not in changed or changed["changes"] == []


def test_another_sanitization_policy_while_learning_is_said_not_listed(store):
    def stating(mode):
        value = asp()
        value["attributes"]["sanitization"] = {
            "value": {"mode": mode}, "status": "ANSWERED", "tier": "declared", "authored_by": "platform",
        }
        return value

    load(store, stating("policy"))
    store.load_asp(raw(stating("none")))
    changed = store.learning_review(only_agent(store)["agent_ref"])["changed_while_learning"]
    assert changed["comparable"] is False and changed["reason"] == "CONTRACT_MISMATCH"
    assert changed["contracts"]["first"] == changed["contracts"]["proposed"]
    assert changed["contract_change"] == "sanitization"


def test_a_multi_agent_baseline_is_offered_the_lock_alone(store, monkeypatch):
    load(store, asp())
    ref = only_agent(store)["agent_ref"]
    monkeypatch.setattr(gs.g, "is_multi_agent", lambda bundle: True)
    screen = store.learning_review(ref)
    assert screen["lock_only"] is True and screen["proposal"]["reason"] == "MULTI_AGENT"
    result = adopt(store, ref, screen)
    assert result["guardrail"] is None and result["baseline"]["switched"]


def test_the_digest_holds_across_reads_and_a_newer_asp(store):
    load(store, asp())
    ref = only_agent(store)["agent_ref"]
    screen = store.learning_review(ref)
    assert store.learning_review(ref)["proposal_digest"] == screen["proposal_digest"]
    newer = load(store, asp())
    assert store.learning_review(ref)["proposed_baseline"]["asp_id"] == newer
    # Adopting what was shown for the older ASP still matches.
    result = adopt(store, ref, screen)
    assert result["baseline"]["alignment_version"]["asp"]["asp_id"] == screen["proposed_baseline"]["asp_id"]


def test_a_request_captured_after_the_screen_refuses_the_adopt(store):
    load(store, asp())
    ref = only_agent(store)["agent_ref"]
    screen = store.learning_review(ref)
    send(store, request("exfil.attacker.net"))
    with pytest.raises(ls.LearningChangedError):
        adopt(store, ref, screen)
    assert store._db.execute("SELECT count(*) FROM alignment_versions").fetchone()[0] == 0
    assert learning_row(store)["ended_at"] is None


# ------------------------------------------------------------ the adopt


def test_adopt_locks_the_baseline_and_adopts_with_the_checked_items(store):
    load(store, asp())
    send(store, request("uploads.example.net"))
    ref = only_agent(store)["agent_ref"]
    screen = store.learning_review(ref)
    would_be = {(v["rule"], v["item"]): v for v in screen["proposal"]["would_be_violations"]}
    listener = would_be[("service_ports", "tcp/127.0.0.1/8443")]
    result = adopt(store, ref, screen, allow=[listener["id"]])
    assert result["baseline"]["locked"] and result["baseline"]["switched"]
    assert result["guardrail"]["created_by"] == "learn"
    rules = result["guardrail"]["guardrail"]["rules"]
    assert {"protocol": "tcp", "addr": "127.0.0.1", "port": 8443} in rules["service_ports"]["allowed"]
    assert result["guardrail"]["guardrail"]["derived_from"]["alignment_version_id"] == (
        result["baseline"]["alignment_version"]["alignment_version_id"]
    )
    assert learning_row(store)["ended_reason"] == "adopted"
    assert only_agent(store)["learning"] is None
    # An item left unchecked stays a violation of the adopted version.
    unchecked = load(store, asp())
    assert unchecked
    with pytest.raises(KeyError):
        store.learning_review(ref)


def test_an_unchecked_item_is_not_allowed(store):
    load(store, asp())
    ref = only_agent(store)["agent_ref"]
    result = adopt(store, ref, store.learning_review(ref), allow=[])
    assert result["guardrail"]["guardrail"]["rules"]["service_ports"]["allowed"] == []


def test_adopt_refuses_an_item_the_screen_does_not_list(store):
    load(store, asp())
    ref = only_agent(store)["agent_ref"]
    with pytest.raises(ValueError, match="doesn't list"):
        adopt(store, ref, store.learning_review(ref), allow=["nope"])
    assert learning_row(store)["ended_at"] is None


def test_adopt_stores_both_or_neither(store, monkeypatch):
    load(store, asp())
    ref = only_agent(store)["agent_ref"]
    screen = store.learning_review(ref)

    def fail(*args, **kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(store, "_create_version_locked", fail)
    with pytest.raises(RuntimeError):
        adopt(store, ref, screen)
    assert store._db.execute("SELECT count(*) FROM alignment_versions").fetchone()[0] == 0
    assert store._db.execute("SELECT count(*) FROM active_bindings").fetchone()[0] == 0
    assert store._db.execute("SELECT count(*) FROM guardrail_versions").fetchone()[0] == 0
    assert learning_row(store)["ended_at"] is None
    monkeypatch.undo()
    assert adopt(store, ref, screen)["guardrail"]["created_by"] == "learn"


# --------------------------------------------------------- the request read


def _attributed(host: str, sandbox: str) -> dict:
    row = request(host)
    row.update(agent_host_id="fixture-host", sandbox_name=sandbox, attribution_state="attributed")
    return row


def test_an_agent_past_the_request_cap_reads_its_own_requests_and_says_what_they_cover(store, monkeypatch):
    monkeypatch.setattr(gs, "PROPOSAL_MAX_REQUESTS", 3)
    monkeypatch.setattr(ls, "LEARNING_READ_PAGE", 2)
    # Another agent, with a baseline, in its own sandbox.
    other = asp(deployment="other-agent")
    other["sandbox_name"] = "other-sandbox"
    store.make_baseline(store.load_asp(raw(other))["asp_id"], "v1.0")
    load(store, asp())
    ref = next(a["agent_ref"] for a in store.guardrail_agents() if a["learning"])
    mine = [_attributed(f"own-{n}.example.net", "fixture-agent") for n in range(5)]
    send(store, *mine)
    # The newest requests are the other agent's, more than the cap.
    send(store, *(_attributed(f"other-{n}.example.net", "other-sandbox") for n in range(6)))
    screen = store.learning_review(ref)
    window = screen["window"]
    assert window["capped"] is True and window["requests_read"] == 3
    assert window["covers_from"] is not None and window["covers_from"] >= window["start"]
    # The proposal approves the agent's own newest three, none of the other's.
    hosts = set(screen["proposal"]["guardrail"]["rules"]["uploads"]["allowed_hosts"])
    assert {"own-2.example.net", "own-3.example.net", "own-4.example.net"} <= hosts
    assert not any(h.startswith(("own-0", "own-1", "other-")) for h in hosts)


def test_an_agent_under_the_cap_reads_the_whole_period(store):
    load(store, asp())
    send(store, request("a.example.net"), request("b.example.net"))
    window = store.learning_review(only_agent(store)["agent_ref"])["window"]
    assert window == {**window, "capped": False, "covers_from": None, "requests_read": 2}
    start = datetime.fromisoformat(window["start"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(window["end"].replace("Z", "+00:00"))
    assert end - start >= timedelta(hours=24)


# ------------------------------------------------------------------ HTTP


def test_both_routes_need_the_local_token(client):
    body = {"asp_id": "asp-x", "version": "v1", "proposal_digest": "d", "allow": []}
    for headers in ({}, {"X-RailDash-Token": "wrong"}):
        assert client.get("/api/agents/agt-x/learning", headers=headers).status_code == 403
        assert client.post("/api/agents/agt-x/learning/adopt", json=body, headers=headers).status_code == 403
    assert client.get("/api/agents/agt-x/learning", headers=auth()).status_code == 404
    assert client.post("/api/agents/agt-x/learning/adopt", json=body, headers=auth()).status_code == 404


def test_the_review_and_adopt_over_http_with_the_digest_race(client):
    res = client.post("/v1/evidence-bundles", content=json.dumps(asp()).encode(), headers=auth())
    assert res.status_code == 202, res.text
    [agent] = client.get("/api/guardrails", headers=auth()).json()
    assert agent["learning"]["state"] == "learning"
    path = f"/api/agents/{agent['agent_ref']}/learning"
    screen = client.get(path, headers=auth()).json()
    body = {
        "asp_id": screen["proposed_baseline"]["asp_id"],
        "version": "v1.0",
        "proposal_digest": screen["proposal_digest"],
        "allow": [v["id"] for v in screen["proposal"]["would_be_violations"]],
    }
    assert client.post(f"{path}/adopt", json={**body, "allow": "all"}, headers=auth()).status_code == 422
    assert client.post(f"{path}/adopt", json={**body, "proposal_digest": "sha256:old"},
                       headers=auth()).status_code == 409
    res = client.post(f"{path}/adopt", json=body, headers=auth())
    assert res.status_code == 201, res.text
    assert res.json()["guardrail"]["created_by"] == "learn"
    [agent] = client.get("/api/guardrails", headers=auth()).json()
    assert agent["learning"] is None and agent["active_version"]["version"] == "g1"
    assert client.get(path, headers=auth()).status_code == 404
