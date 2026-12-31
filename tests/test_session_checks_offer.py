"""DR-396: a guardrail locked before the agent's first call to a host with
sessions has no account check there, and is offered it."""

from __future__ import annotations

import json
import time

import pytest

from raildash import guardrail as g
from raildash import guardrail_store
from test_guardrail import store  # noqa: F401
from test_guardrail_custody import rows, send
from test_guardrail_narrow_uploads import _agent, client  # noqa: F401
from test_session_binding import OTHER, OWN, SPEC_RAW, SUPPORT, call

ENTRIES = [f"{SUPPORT} GET /v1/orders profile", f"{SUPPORT} GET /v1/profiles/{{ref}} ref",
           f"{SUPPORT} PATCH /v1/profiles/{{ref}} ref"]
RATE = g.SESSION_RATE_MEMBER


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    """Every read of the offer works it out again."""
    monkeypatch.setattr(guardrail_store, "STATEMENT_OFFER_MAX_AGE", 0)
    monkeypatch.setattr(guardrail_store, "SESSION_OFFER_EMPTY_AGE", 0)


def locked_early(store):  # noqa: F811
    """The spec is imported, and the guardrail adopted before any call."""
    store.import_api_spec(SUPPORT, SPEC_RAW)
    ref, active = _agent(store, SUPPORT)
    assert not {g.ACCOUNT_MEMBER, RATE} & set(active["guardrail"]["rules"]["out_of_spec_calls"])
    return ref


def read(ref=OWN, session="s-alice"):
    return call("GET", f"/v1/profiles/{ref}", session=session)


def offer(store, ref):  # noqa: F811
    return store.guardrail_detail(ref)["session_checks_offer"]


def second_accounts(store, ref):  # noqa: F811
    return [item for _, item in rows(store, ref) if item.endswith("(second account)")]


def test_after_the_first_call_the_checks_are_offered_and_a_second_account_is_then_a_row(store):  # noqa: F811
    ref = locked_early(store)
    assert offer(store, ref) is None
    send(store, read(), read(OTHER))
    assert second_accounts(store, ref) == []  # what the early lock misses
    shown = offer(store, ref)
    assert shown["hosts"] == [{"host": SUPPORT, g.ACCOUNT_MEMBER: ENTRIES}] and shown[RATE] == 30
    made = store.add_session_checks(ref, [SUPPORT])
    rule = made["guardrail"]["rules"]["out_of_spec_calls"]
    assert made["created_by"] == "add_session_checks" and rule[g.ACCOUNT_MEMBER] == ENTRIES and rule[RATE] == 30
    assert g.guardrail_problems(made["guardrail"]) == [] and offer(store, ref) is None
    time.sleep(0.01)
    send(store, read(session="s-bob"), read(OTHER, session="s-bob"))
    assert second_accounts(store, ref) == [f"{ENTRIES[1]} (second account)"]


def test_only_those_members_are_added(store):  # noqa: F811
    ref = locked_early(store)
    before = store.guardrail_detail(ref)["active"]["guardrail"]["rules"]
    send(store, read())
    after = store.add_session_checks(ref, [SUPPORT])["guardrail"]["rules"]
    for member in (g.ACCOUNT_MEMBER, RATE):
        after["out_of_spec_calls"].pop(member)
    assert after == before


def test_a_dismissed_host_is_not_offered_again(store):  # noqa: F811
    ref = locked_early(store)
    send(store, read())
    assert store.dismiss_session_checks(ref, [SUPPORT])["dismissed"] == [SUPPORT]
    assert offer(store, ref) is None
    with pytest.raises(ValueError, match="not in the account checks offer"):
        store.add_session_checks(ref, [SUPPORT])


def test_entries_the_user_took_off_are_not_offered_again(store):  # noqa: F811
    ref = locked_early(store)
    send(store, read())
    made = store.add_session_checks(ref, [SUPPORT])["guardrail"]
    rules = json.loads(json.dumps(made["rules"]))
    del rules["out_of_spec_calls"][g.ACCOUNT_MEMBER], rules["out_of_spec_calls"][RATE]
    store.edit_guardrail(made["guardrail_version_id"], rules)
    assert offer(store, ref) is None


def test_a_host_first_called_later_keeps_the_rate_that_is_set(store):  # noqa: F811
    other = "billing.example"
    ref = locked_early(store)
    store.import_api_spec(other, SPEC_RAW)
    send(store, read())
    store.add_session_checks(ref, [SUPPORT])
    send(store, call("GET", f"/v1/profiles/{OWN}", session="s-alice", host=other))
    shown = offer(store, ref)
    assert [entry["host"] for entry in shown["hosts"]] == [other] and shown[RATE] is None
    rule = store.add_session_checks(ref, [other])["guardrail"]["rules"]["out_of_spec_calls"]
    assert len(rule[g.ACCOUNT_MEMBER]) == 6 and rule[RATE] == 30


def test_a_host_without_sessions_or_past_the_read_limit_is_not_offered(store, monkeypatch):  # noqa: F811
    ref = locked_early(store)
    send(store, call("GET", "/v1/x", host="plain.example"))
    assert offer(store, ref) is None
    send(store, read())
    assert offer(store, ref) is not None
    monkeypatch.setattr(guardrail_store, "PROPOSAL_MAX_REQUESTS", 1)
    assert offer(store, ref) is None


def test_captures_are_not_read_once_every_host_has_its_entries(store, monkeypatch):  # noqa: F811
    ref = locked_early(store)
    send(store, read())
    store.add_session_checks(ref, [SUPPORT])
    monkeypatch.setattr(g, "new_session_checks", lambda *_: pytest.fail("read the captures"))
    assert offer(store, ref) is None


def test_an_empty_answer_is_kept_a_minute_and_an_offer_ten(store, monkeypatch):  # noqa: F811
    monkeypatch.setattr(guardrail_store, "SESSION_OFFER_EMPTY_AGE", 60)
    monkeypatch.setattr(guardrail_store, "STATEMENT_OFFER_MAX_AGE", 600)
    ref = locked_early(store)
    assert offer(store, ref) is None
    send(store, read())
    assert offer(store, ref) is None
    [kept] = store._session_offer_cache.values()
    kept["at"] -= 61
    assert offer(store, ref) is not None
    [kept] = store._session_offer_cache.values()
    kept["at"] -= 61
    monkeypatch.setattr(g, "new_session_checks", lambda *_: pytest.fail("read the captures"))
    assert offer(store, ref) is not None


def test_a_host_whose_entries_do_not_fit_is_left_out(store):  # noqa: F811
    specs = {SUPPORT: store_index()}
    rules = {"out_of_spec_calls": {}}
    requests = [read()]
    assert g.new_session_checks(rules, [], [], requests, specs)["hosts"]
    most = g._V7_OUT_OF_SPEC[g.ACCOUNT_MEMBER]["maxItems"]
    full = {"out_of_spec_calls": {g.ACCOUNT_MEMBER: [f"h{n}.example GET /a id" for n in range(most - 2)]}}
    assert g.new_session_checks(full, [], [], requests, specs) == {"hosts": [], RATE: None}


def store_index():
    from raildash import api_specs
    return api_specs.parse_spec(SPEC_RAW)


def test_the_panel_still_shows_the_state_when_the_offer_fails(store, monkeypatch):  # noqa: F811
    ref = locked_early(store)
    send(store, read())

    def broken(*_):
        raise RuntimeError("no")

    monkeypatch.setattr(g, "new_session_checks", broken)
    detail = store.guardrail_detail(ref)
    assert detail["session_checks_offer"] is None and detail["state"]


def test_unreadable_dismissals_count_as_none(store):  # noqa: F811
    ref = locked_early(store)
    send(store, read())
    key = store._session_checks_key(*store._resolve_agent_ref(ref))
    for value in ("{", "{}", "[1]"):
        store._db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, value))
        assert offer(store, ref)["hosts"]


def test_the_routes_take_the_token_and_the_offered_hosts(client):  # noqa: F811
    from raildash import app as app_module
    http, db = client
    ref = locked_early(db)
    send(db, read())
    url, token = f"/api/guardrails/{ref}/session-checks", {"X-RailDash-Token": app_module.LOCAL_TOKEN}
    assert http.post(url, json={"hosts": [SUPPORT]}).status_code in (401, 403)
    for bad in ({}, {"hosts": []}, {"hosts": SUPPORT}, {"hosts": [SUPPORT, SUPPORT]}):
        assert http.post(url, json=bad, headers=token).status_code == 422
    assert http.post(url, json={"hosts": ["x.example"]}, headers=token).status_code == 409
    assert http.post(url, json={"hosts": [SUPPORT]}, headers=token).status_code == 201
    assert http.post(f"{url}/dismiss", json={"hosts": [SUPPORT]}, headers=token).status_code == 409


@pytest.mark.parametrize("path", ["session-checks", "session-checks/dismiss", "narrow-uploads", "narrow-uploads/dismiss"])
def test_an_offer_of_a_thousand_hosts_can_be_sent(client, path):  # noqa: F811
    from raildash import app as app_module
    http, _ = client
    hosts = [".".join([f"{n:04d}", *(letter * 60 for letter in "abcd")]) for n in range(1000)]
    res = http.post(f"/api/guardrails/agt-{'0' * 24}/{path}", json={"hosts": hosts},
                    headers={"X-RailDash-Token": app_module.LOCAL_TOKEN})
    assert res.status_code == 404, res.text  # no such agent: the body was read
