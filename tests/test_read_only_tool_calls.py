"""DR-322: a SQL statement that writes, in an MCP tool's argument where the
agent's SQL only read, is a row under v12's `data_actions.read_only_statements`."""

from __future__ import annotations

import copy
import itertools
import json
import time

import pytest

from raildash import guardrail as g
from raildash import sql_statements as sql
from raildash import tool_calls as tc
from raildash.json_safety import loads
from test_guardrail_custody import baseline, live, rows, send
from test_guardrail_data_actions import ENDPOINT, call, evaluate, mcp, rule, store  # noqa: F401

TOOL = f"mcp@{ENDPOINT}__query"
ENTRY = {"tool": TOOL, "argument": "sql"}
ITEM = f"{TOOL} sql (writes)"
READ = "SELECT id, total FROM orders WHERE total > 20"
WRITE = "UPDATE orders SET total = 0 WHERE customer = 'c-91'"
SCHEMA = {"type": "object", "properties": {"sql": {"type": "string"}, "note": {"type": "string"}}}
LISTING = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [
    {"name": "query", "description": "Run a read-only SQL query.", "inputSchema": SCHEMA}]}}


def judged(text, *, cls="observed", tool=TOOL, argument="sql", **more):
    return {"tool": tool, "class": cls, "classified": ["read"], "undeclared": [], "unreadable": False, "bytes": 1,
            "content_kinds": [], "endpoint": ENDPOINT, "not_offered": False, "arguments": {argument: text, **more}}


def allowing(*entries):
    return {**rule([{"tool": TOOL, "actions": ["read"]}]), **({"read_only_statements": list(entries)} if entries else {})}


def adopted_after(store, *texts):  # noqa: F811
    """An agent that sent `texts` through the tool while learning, adopted."""
    live(store)
    send(store, mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, LISTING),
         *[call("query", {"sql": text, "note": "hello"}) for text in texts])
    alignment, ref = baseline(store)
    contract = store.propose_guardrail(alignment["alignment_version_id"])["guardrail"]
    assert g.guardrail_problems(contract) == []
    store.adopt_guardrail(alignment["alignment_version_id"])
    return ref, contract


def test_a_write_where_the_tools_sql_only_read_is_a_row():
    assert evaluate(allowing(ENTRY), [judged(READ)]) == {}
    assert evaluate(allowing(), [judged(WRITE)]) == {}
    found = evaluate(allowing(ENTRY), [judged(WRITE)])
    assert set(found) == {ITEM}
    detail = found[ITEM]["detail"]
    assert found[ITEM]["rule"] == "data_actions"
    assert (detail["kind"], detail["verb"], detail["tool"], detail["argument"]) == (g.STATEMENT_WRITE, "UPDATE", TOOL, "sql")
    # The statement holds customer data: the row never does.
    assert "c-91" not in json.dumps(found) and "SET" not in json.dumps(found)


def test_only_the_listed_tool_and_argument_are_read():
    assert evaluate(allowing(ENTRY), [judged(READ, note="Update me when it ships")]) == {}
    other = f"mcp@{ENDPOINT}__run"
    assert ITEM not in evaluate(allowing(ENTRY), [judged(WRITE, tool=other)])
    assert evaluate(allowing(ENTRY), [{**judged(READ), "arguments": {}}]) == {}


def test_a_statement_too_long_to_read_is_a_row():
    assert evaluate(allowing(ENTRY), [judged(READ + " " * sql.MAX_CHARS)])[ITEM]["detail"]["verb"] is None


@pytest.mark.parametrize("order", [("requested", "observed"), ("observed", "requested")])
def test_the_wire_outranks_the_model_asking(order):
    found = evaluate(allowing(ENTRY), [judged(WRITE, cls=cls) for cls in order])
    assert found[ITEM]["evidence_class"] == "observed"


def test_what_one_request_makes_it_read_is_bounded():
    many = [judged(READ.ljust(sql.MAX_CHARS)) for _ in range(256)]
    began = time.process_time()
    found = evaluate(allowing(ENTRY), many)
    assert time.process_time() - began < 5  # reading them all takes a minute or more
    assert set(found) == {ITEM} and found[ITEM]["detail"]["verb"] is None
    assert evaluate(allowing(ENTRY), many[:2]) == {}


def test_allowing_the_tools_actions_does_not_allow_the_write():
    """What the tool may do is one question, what this agent's SQL did another."""
    rules = {**allowing(ENTRY), "allowed": [{"tool": "*", "actions": list(g.DATA_ACTION_KINDS)}]}
    assert set(evaluate(rules, [judged(WRITE)])) == {ITEM}


def test_the_member_is_contract_v12_and_validated(store):  # noqa: F811
    _, contract = adopted_after(store, READ)
    assert contract["guardrail_contract_version"] == 12 == g.GUARDRAIL_CONTRACT_VERSION_V12
    both = copy.deepcopy(contract)
    both["rules"]["out_of_spec_calls"]["read_only_statements"] = ["orders.example POST /v1/query sql"]
    assert g.contract_version(both["rules"]) == 12 and g.guardrail_problems(both) == []
    for bad in ([], [ENTRY, ENTRY], [{"tool": TOOL}], [{**ENTRY, "tool": "mcp@*"}], [f"{TOOL} sql"]):
        both["rules"]["data_actions"]["read_only_statements"] = bad
        assert g.guardrail_problems(both) != []
    both["rules"]["data_actions"]["read_only_statements"] = []
    cleared = g.without_empty_operations(both["rules"])
    assert "read_only_statements" not in cleared["data_actions"] and g.contract_version(cleared) == 11


@pytest.mark.parametrize("window, listed", [
    ([READ, "select count(*) from orders"], True),
    ([READ, "SELECT 1", "show tables", ""], True),  # a client's probes say nothing
    (["SELECT 1"], False),
    ([READ, WRITE], False),  # it writes there already
    ([READ, "Select a gift for Ann"], False),  # not an argument that carries SQL
])
def test_the_proposal_lists_the_arguments_that_only_read(store, window, listed):  # noqa: F811
    _, contract = adopted_after(store, *window)
    assert contract["rules"]["data_actions"].get("read_only_statements") == ([ENTRY] if listed else None)
    assert (contract["guardrail_contract_version"] == 12) is listed


def test_from_learning_to_a_row_to_allow_this(store):  # noqa: F811
    ref, _ = adopted_after(store, READ)
    send(store, call("query", {"sql": "SELECT name FROM customers"}))
    assert ("data_actions", ITEM) not in rows(store, ref)
    send(store, call("query", {"sql": WRITE}))
    row = rows(store, ref)[("data_actions", ITEM)]
    assert row["counts"] and row["detail"]["verb"] == "UPDATE" and "c-91" not in json.dumps(row)
    assert store.guardrail_detail(ref)["rules"]["data_actions"]["state"] == "violated"
    store.allow_guardrail_row(row["row_id"])
    active = store.guardrail_detail(ref)["active"]["guardrail"]
    assert "read_only_statements" not in active["rules"]["data_actions"]
    assert active["guardrail_contract_version"] < 12
    assert not rows(store, ref)[("data_actions", ITEM)]["counts"]


def test_a_nested_argument_from_learning_to_a_row(store):  # noqa: F811
    live(store)
    batch = lambda *texts: call("query", {"batch": [{"sql": text, "name": "a report"} for text in texts]})  # noqa: E731
    send(store, mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, LISTING), batch(READ, "SELECT 1"))
    alignment, ref = baseline(store)
    contract = store.propose_guardrail(alignment["alignment_version_id"])["guardrail"]
    assert contract["rules"]["data_actions"]["read_only_statements"] == [{"tool": TOOL, "argument": "batch[].sql"}]
    store.adopt_guardrail(alignment["alignment_version_id"])
    item = ("data_actions", f"{TOOL} batch[].sql (writes)")
    send(store, batch(READ, READ))
    assert item not in rows(store, ref)
    send(store, batch(READ, WRITE))
    assert rows(store, ref)[item]["detail"]["verb"] == "UPDATE"


def test_several_calls_in_one_request_read_the_same_before_and_after(store):  # noqa: F811
    """The proposal lists nothing the same request would then be a row for."""
    message = [{"jsonrpc": "2.0", "id": n, "method": "tools/call",
                "params": {"name": "query", "arguments": {"batch": [READ] * 4_000}}} for n in (1, 2)]
    live(store)
    send(store, mcp(message))
    alignment, ref = baseline(store)
    contract = store.propose_guardrail(alignment["alignment_version_id"])["guardrail"]
    assert "read_only_statements" not in contract["rules"]["data_actions"]
    halves = {}
    g.add_argument_kinds(halves, [judged([READ] * 3_000, argument="batch")] * 2)
    entry = {"tool": TOOL, "argument": "batch[]"}
    assert g.read_only_arguments(halves) == {"read_only_statements": [entry]}
    assert evaluate(allowing(entry), [judged([READ] * 3_000, argument="batch")] * 2) == {}


def test_allow_this_keeps_the_other_arguments():
    other = {"tool": TOOL, "argument": "filter"}
    rules = {"data_actions": allowing(other, ENTRY)}
    row = evaluate(rules["data_actions"], [judged(WRITE)])[ITEM]
    assert not g.item_allowed({"rules": rules}, row)
    after = g.with_item_allowed(rules, row)
    assert after["data_actions"]["read_only_statements"] == [other]
    assert after["data_actions"]["allowed"] == rules["data_actions"]["allowed"]
    assert g.item_allowed({"rules": after}, row)
    assert g.item_allowed({"rules": {}}, row)  # a version without the rule doesn't judge it


def test_a_call_the_model_asks_for_is_read_too():
    """Its arguments come as JSON text."""
    reply = {"choices": [{"message": {"tool_calls": [{"type": "function", "function": {
        "name": "mcp__orders__query", "arguments": json.dumps({"sql": WRITE, "limit": 5, "more": {"sql": READ}})}}]}}]}
    request = {"model": "m", "messages": [{"role": "user", "content": "hi"}], "tools": []}
    [found] = tc.extract_tool_calls(mcp(request, reply))["calls"]
    assert (found["class"], found["tool"], sql.fields(found["arguments"])) == (
        tc.REQUESTED, "mcp__orders__query", {"sql": [WRITE], "more.sql": [READ]})


@pytest.mark.parametrize("kept_as_text", [False, True])  # RailMon keeps JSON its own parser refuses as text
@pytest.mark.parametrize("tool, argument", [("a\ud800query", "sql"), ("query", "a\ud800b"), ("query", "\udc00")])
def test_half_a_surrogate_pair_cannot_block_the_guardrail(store, tool, argument, kept_as_text):  # noqa: F811
    message = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": tool, "arguments": {argument: READ}}}
    live(store)
    send(store, mcp({"raw": json.dumps(message)} if kept_as_text else message))
    alignment, ref = baseline(store)
    proposal = store.propose_guardrail(alignment["alignment_version_id"])
    json.dumps([proposal, store.guardrail_detail(ref)], ensure_ascii=False).encode()  # as the API answers it
    spelled = [text.encode("utf-8", "backslashreplace").decode() for text in (f"mcp@{ENDPOINT}__{tool}", argument)]
    assert proposal["guardrail"]["rules"]["data_actions"]["read_only_statements"] == [
        dict(zip(("tool", "argument"), spelled))]
    store.adopt_guardrail(alignment["alignment_version_id"])


def test_json_is_otherwise_read_as_it_is():
    text = json.dumps({"a": ["\U0001f600", {"b": "\\ud800", "c": 1.5}], "d": None})
    assert loads(text) == json.loads(text)
    assert loads('["\\ud800x", {"\\udc00": {"\\ud801": 1}}]') == ["\\ud800x", {"\\udc00": {"\\ud801": 1}}]
    assert loads('"\\ud800"') == "\\ud800"


def test_two_names_spelled_alike_keep_both_values():
    """Else a small value under one would hide a large one under the other."""
    from raildash import body_kinds as bk
    text = '{"q\\ud800": "%s", "q\\\\ud800": "x"}' % ("secret " * 400)
    assert loads(text) == {"q\\ud800": "x", "q\\ud800\ufffd1": "secret " * 400}
    for body in (text, text.replace("\\ud800", "", 1)):
        found, parsed, _ = bk._json_value({"raw": body})
        assert parsed and sum(map(len, found.values())) > 2800


def test_many_names_spelled_alike_take_linear_time():
    names = ["".join(half) for half in itertools.product(("\\ud800", "\\\\ud800"), repeat=14)]
    text = "{" + ",".join(f'"{name}": 1' for name in names) + "}"
    began = time.process_time()
    assert len(loads(text)) == len(names) == 2 ** 14
    assert time.process_time() - began < 2  # searching from the start each time takes a minute
