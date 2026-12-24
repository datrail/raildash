"""DR-322: a SQL statement that writes, in a body field where the agent's
SQL only read, is a row under v11's `read_only_statements`."""

from __future__ import annotations

import json
import time

import pytest

from raildash import api_specs as a
from raildash import guardrail as g
from raildash import sql_statements as sql
from test_api_specs import call, portal_guardrail, spec
from test_guardrail import store  # noqa: F401
from test_guardrail_narrow_uploads import now  # noqa: F401

HOST = "orders.example"
ENTRY = f"{HOST} POST /v1/query sql"
READ = "SELECT id, total FROM orders WHERE total > 20"
WRITE = "UPDATE orders SET total = 0 WHERE customer = 'c-91'"


@pytest.fixture()
def orders() -> dict:
    schema = {"type": "object", "properties": {"sql": {"type": "string"}, "note": {"type": "string"}}}
    return a.parse_spec(spec({"/v1/query": {"post": {
        "operationId": "queryOrders", "summary": "Read-only.",
        "requestBody": {"content": {"application/json": {"schema": schema}}},
        "responses": {"200": {"description": "ok"}}}}}, servers=[{"url": f"https://{HOST}"}]))


def query(text, field: str = "sql", **more) -> dict:
    return call("POST", "/v1/query", {field: text, **more}, host=HOST)


def guardrail_with(**out_of_spec) -> dict:
    value = portal_guardrail(**out_of_spec)
    value["rules"]["out_of_spec_calls"]["allowed_hosts"].append(HOST)
    value["guardrail_contract_version"] = g.contract_version(value["rules"])
    return value


def rows(value: dict, request: dict, index: dict) -> list[dict]:
    return [v for v in g.evaluate_request(value, request, spec=index)["out_of_spec_calls"]
            if v["detail"].get("kind") == g.STATEMENT_WRITE]


@pytest.mark.parametrize("text, verb", [
    (READ, None),
    ("select a from b where note = 'x; delete from b'", None),
    ("select a from b where x = 'it''s' -- ; drop table b", None),
    ("/* update b */ select a from (select c from d) e", None),
    ('select "delete", `update` from b', None),
    ("(select a from b) union (select c from d)", None),
    ("select a from b for update", None),
    ("select replace(a, 'x', 'y') from b", None),
    ("with t as (select upper(replace(a, 'x', 'y')) from b) select * from t", None),
    ("explain delete from b", None),
    (WRITE, "UPDATE"),
    ("  insert into b values (1)", "INSERT"),
    ("select a from b; DELETE from b", "DELETE"),
    ("-- a report\ndelete from b", "DELETE"),
    ("/*!50000 delete */ from b", "DELETE"),
    ("with t as (delete from b returning *) select * from t", "DELETE"),
    ("with t as (select a from b) insert into c select * from t", "INSERT"),
    ("select a into c from b", "SELECT INTO"),
    ("explain analyze delete from b", "DELETE"),
    ("drop table b", "DROP"), ("call purge()", "CALL"),
    # `#` is an operator in PostgreSQL, where a backslash escapes nothing.
    ("select a #> '{b}' from c; delete from c", "DELETE"),
    (r"select a from b where c = '\'; delete from b -- '", "DELETE"),
    (r"select a from b where c = 'it\'s' ; delete from b", "DELETE"),
])
def test_which_statements_write(text, verb):
    assert sql.write_verb(text) == verb
    assert sql.reads(text) is (verb is None)


@pytest.mark.parametrize("text", [
    "Select a gift for Ann", "Update me on the order", "With thanks, Ann", "select 1", "", " ; ", "'", "42", None, 7,
    "begin; select a from b; commit", "select a from b" + " " * sql.MAX_CHARS,
])
def test_what_is_not_surely_a_query_that_reads(text):
    assert sql.reads(text) is False


@pytest.mark.parametrize("piece", ["'", '"', '"\\', "\\'", "[", "`", "(", "/*", "/*!", "$a$", "$$", "--", ";", "with x as ("])
def test_the_time_is_linear_in_what_the_agent_writes(piece):
    text = (piece * sql.MAX_CHARS)[:sql.MAX_CHARS]
    began = time.monotonic()
    sql.write_verb(text)
    sql.reads(text)
    assert time.monotonic() - began < 5  # a quadratic pattern took 10 to 26 s


def test_the_member_is_contract_v11_and_validated():
    value = guardrail_with(read_only_statements=[ENTRY])
    assert value["guardrail_contract_version"] == 11 == g.GUARDRAIL_CONTRACT_VERSION_V11
    assert g.guardrail_problems(value) == []
    both = guardrail_with(read_only_statements=[ENTRY], privilege_fields=True)
    assert both["guardrail_contract_version"] == 11 and g.guardrail_problems(both) == []
    for bad in ([], ["*.example POST /v1/query sql"], [f"{HOST} POST /v1/query"], [ENTRY, ENTRY]):
        assert g.guardrail_problems(guardrail_with(read_only_statements=bad)) != []
    cleared = g.without_empty_operations(guardrail_with(read_only_statements=[])["rules"])
    assert g.contract_version(cleared) < 11


def test_a_write_where_the_agent_only_read_is_a_row(orders):
    value = guardrail_with(read_only_statements=[ENTRY])
    assert rows(value, query(READ), orders) == []
    assert rows(guardrail_with(), query(WRITE), orders) == []
    [row] = rows(value, query(WRITE), orders)
    assert row["item"] == f"{ENTRY} (writes)"
    assert (row["detail"]["verb"], row["detail"]["field"], row["detail"]["operation"]) == ("UPDATE", "sql", "queryOrders")
    # The statement holds customer data: the row never does.
    assert "c-91" not in json.dumps(row) and "SET" not in json.dumps(row)


def test_a_field_not_listed_is_not_read(orders):
    value = guardrail_with(read_only_statements=[ENTRY])
    assert rows(value, query(READ, note="Update me when it ships"), orders) == []


def test_allow_this_takes_the_field_off_the_list(orders):
    other = f"{HOST} POST /v1/query note"
    value = guardrail_with(read_only_statements=sorted([ENTRY, other]))
    [row] = rows(value, query(WRITE), orders)
    assert not g.item_allowed(value, row)
    rules = g.with_item_allowed(value["rules"], row)
    assert rules["out_of_spec_calls"]["read_only_statements"] == [other]
    after = {**value, "rules": rules}
    assert g.item_allowed(after, row) and rows(after, query(WRITE), orders) == []
    last = g.with_item_allowed(guardrail_with(read_only_statements=[ENTRY])["rules"], row)
    assert "read_only_statements" not in last["out_of_spec_calls"]
    assert g.item_allowed(guardrail_with(), row)  # a version without the list doesn't judge it


@pytest.mark.parametrize("window, listed", [
    ([READ, "select count(*) from orders"], True),
    ([READ, WRITE], False),  # it writes there already
    ([READ, "Select a gift for Ann"], False),  # not a field that carries SQL
    ([], False),
])
def test_the_proposal_lists_the_fields_that_only_read(store, orders, window, listed):  # noqa: F811
    from test_guardrail import DECLARED, _lock, v1_bundle
    alignment, bundle = _lock(store, v1_bundle(**DECLARED))
    proposal = g.propose_guardrail(alignment, bundle, [query(text, note="hello") for text in window],
                                   guardrail_version_id="grd-1", version="g1",
                                   created_at="2026-09-24T00:02:00Z", specs={HOST: orders})
    guardrail = proposal["guardrail"]
    assert g.guardrail_problems(guardrail) == []
    assert guardrail["rules"]["out_of_spec_calls"].get("read_only_statements") == ([ENTRY] if listed else None)
    assert (guardrail["guardrail_contract_version"] == 11) is listed
    assert not [v for v in proposal["would_be_violations"] if v["detail"].get("kind") == g.STATEMENT_WRITE]
