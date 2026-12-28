"""DR-322: a guardrail adopted before the SQL checks existed is offered them,
from what the agent's SQL did in the last 24 hours."""

from __future__ import annotations

import json
import time

import pytest

from raildash import guardrail as g
from raildash import guardrail_store
from test_api_specs import spec
from test_guardrail import store  # noqa: F401
from test_guardrail_narrow_uploads import _agent, client, now, rows, send  # noqa: F401

HOST = "orders.example"
FIELD = f"{HOST} POST /v1/query sql"
READ = "SELECT id, total FROM orders WHERE total > 20"
WRITE = "UPDATE orders SET total = 0 WHERE customer = 'c-91'"
SPEC = spec({"/v1/query": {"post": {
    "requestBody": {"content": {"application/json": {"schema": {
        "type": "object", "properties": {"sql": {"type": "string"}, "q": {"type": "string"}}}}}},
    "responses": {"200": {"description": "ok"}}}}}, servers=[{"url": f"https://{HOST}"}])


def sql(text: str, field: str = "sql") -> dict:
    return now(HOST, {field: text}, path="/v1/query")


def upgraded(store):  # noqa: F811
    """An agent whose guardrail was adopted without the checks."""
    ref, active = _agent(store, HOST)
    assert g.STATEMENT_MEMBER not in active["guardrail"]["rules"]["out_of_spec_calls"]
    store.import_api_spec(HOST, SPEC)
    return ref


def offer(store, ref):  # noqa: F811
    return store.guardrail_detail(ref)["statement_checks_offer"]


def fresh(monkeypatch):
    monkeypatch.setattr(guardrail_store, "STATEMENT_OFFER_MAX_AGE", 0)


def test_adding_the_offered_check_flags_the_next_write(store):  # noqa: F811
    ref = upgraded(store)
    send(store, sql(READ))
    shown = offer(store, ref)
    assert shown["fields"] == [FIELD] and shown["arguments"] == []
    made = store.add_statement_checks(ref, {"fields": shown["fields"], "arguments": []})
    assert made["created_by"] == "add_statement_checks"
    assert made["guardrail"]["rules"]["out_of_spec_calls"][g.STATEMENT_MEMBER] == [FIELD]
    assert g.guardrail_problems(made["guardrail"]) == [] and offer(store, ref) is None
    before = set(rows(store, ref))
    time.sleep(0.01)
    send(store, sql(WRITE))
    assert {item for _, item in set(rows(store, ref)) - before} == {f"{FIELD} (writes)"}


@pytest.mark.parametrize("texts", [[], ["SELECT 1"], [READ, WRITE], ["show me flights to rome"]])
def test_a_place_that_did_not_only_read_is_not_offered(store, texts):  # noqa: F811
    ref = upgraded(store)
    send(store, *map(sql, texts))
    assert offer(store, ref) is None


def test_accepting_reads_the_captures_again(store):  # noqa: F811
    ref = upgraded(store)
    send(store, sql(READ))
    shown = offer(store, ref)
    time.sleep(0.01)
    send(store, sql(WRITE))
    assert offer(store, ref) == shown  # kept for ten minutes
    with pytest.raises(ValueError, match="not in the SQL checks offer"):
        store.add_statement_checks(ref, {"fields": [FIELD]})


def test_a_dismissed_place_is_not_offered_again_and_another_is(store, monkeypatch):  # noqa: F811
    fresh(monkeypatch)
    ref = upgraded(store)
    send(store, sql(READ))
    store.dismiss_statement_checks(ref, {"fields": [FIELD]})
    assert offer(store, ref) is None
    send(store, sql(READ, "q"))
    assert offer(store, ref)["fields"] == [FIELD.replace(" sql", " q")]
    assert any(e["action"] == "dismiss_statement_checks" for e in store.guardrail_detail(ref)["events"])


def test_a_place_taken_off_the_list_is_not_offered_again(store, monkeypatch):  # noqa: F811
    fresh(monkeypatch)
    ref = upgraded(store)
    send(store, sql(READ))
    made = store.add_statement_checks(ref, {"fields": [FIELD]})["guardrail"]
    rules = json.loads(json.dumps(made["rules"]))
    rules["out_of_spec_calls"][g.STATEMENT_MEMBER] = []
    store.edit_guardrail(made["guardrail_version_id"], rules)
    assert offer(store, ref) is None


def test_a_window_past_the_read_limit_is_not_offered(store, monkeypatch):  # noqa: F811
    ref = upgraded(store)
    send(store, sql(READ))
    monkeypatch.setattr(guardrail_store, "PROPOSAL_MAX_REQUESTS", 1)
    assert offer(store, ref) is None


def test_tool_arguments_need_the_data_actions_rule_and_the_list_stays_in_bounds():
    argument = {"tool": "mcp@db.example/mcp__query", "argument": "sql"}
    rules = {"out_of_spec_calls": {}, g.DATA_ACTIONS: {}}
    find = lambda rules, found: g.new_statement_checks(rules, [], {}, [], {}, found)["arguments"]  # noqa: E731
    assert find(rules, [argument]) == [argument]
    assert find({"out_of_spec_calls": {}}, [argument]) == []
    most = g._V12_STATEMENTS["maxItems"]
    many = [{"tool": f"t{n}", "argument": "sql"} for n in range(most - 1)]
    full = {"out_of_spec_calls": {}, g.DATA_ACTIONS: {g.STATEMENT_MEMBER: many}}
    assert find(full, [argument, {"tool": "zz", "argument": "sql"}]) == [argument]
    added = g.with_statement_checks(rules, {"fields": [], "arguments": [argument]})
    assert added[g.DATA_ACTIONS][g.STATEMENT_MEMBER] == [argument] and rules[g.DATA_ACTIONS] == {}


def test_the_routes_take_the_token_and_the_shown_places(client):  # noqa: F811
    from raildash import app as app_module
    http, db = client
    ref = upgraded(db)
    send(db, sql(READ))
    url, token = f"/api/guardrails/{ref}/statement-checks", {"X-RailDash-Token": app_module.LOCAL_TOKEN}
    assert http.post(url, json={"fields": [FIELD]}).status_code in (401, 403)
    for bad in ({}, {"fields": []}, {"fields": FIELD}, {"hosts": [HOST]}):
        assert http.post(url, json=bad, headers=token).status_code == 422
    assert http.post(url, json={"fields": ["x"]}, headers=token).status_code == 409
    assert http.post(url, json={"fields": [FIELD]}, headers=token).status_code == 201
    assert http.post(f"{url}/dismiss", json={"fields": [FIELD]}, headers=token).status_code == 409


def test_the_panel_still_shows_the_state_when_the_offer_fails(store, monkeypatch):  # noqa: F811
    ref = upgraded(store)
    send(store, sql(READ))

    def broken(*_):
        raise RuntimeError("no")

    monkeypatch.setattr(g, "new_statement_checks", broken)
    detail = store.guardrail_detail(ref)
    assert detail["statement_checks_offer"] is None and detail["state"]


def test_a_place_left_out_when_adopting_is_offered_until_dismissed(store):  # noqa: F811
    from test_guardrail_custody import baseline
    store.import_api_spec(HOST, SPEC)
    send(store, sql(READ))
    time.sleep(0.01)
    alignment, ref = baseline(store)
    rules = store.propose_guardrail(alignment["alignment_version_id"])["guardrail"]["rules"]
    assert rules["out_of_spec_calls"].pop(g.STATEMENT_MEMBER) == [FIELD]
    store.adopt_guardrail(alignment["alignment_version_id"], rules)
    assert offer(store, ref)["fields"] == [FIELD]
    store.dismiss_statement_checks(ref, {"fields": [FIELD]})
    assert offer(store, ref) is None


def test_more_places_than_a_version_holds_are_offered_in_turn(client, monkeypatch):  # noqa: F811
    from raildash import app as app_module
    fresh(monkeypatch)
    http, db = client
    ref = upgraded(db)
    url, token = f"/api/guardrails/{ref}/statement-checks", {"X-RailDash-Token": app_module.LOCAL_TOKEN}
    nested = {"q": {f"{n:04}": {"sql": READ} for n in range(1030)}}
    send(db, now(HOST, nested, path="/v1/query"))
    first = offer(db, ref)["fields"]
    assert len(first) == g._V11_STATEMENTS["maxItems"]
    assert http.post(f"{url}/dismiss", json={"fields": first}, headers=token).status_code == 201
    second = offer(db, ref)["fields"]
    assert len(second) == 6 and not set(first) & set(second)
    assert http.post(url, json={"fields": second}, headers=token).status_code == 201


def test_unreadable_dismissals_count_as_none(store):  # noqa: F811
    ref = upgraded(store)
    send(store, sql(READ))
    key = store._statement_checks_key(*store._resolve_agent_ref(ref))
    for value in ("{", "[]", '{"fields": 1}'):
        store._db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, value))
        assert offer(store, ref)["fields"] == [FIELD]
