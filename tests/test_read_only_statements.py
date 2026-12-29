"""DR-322: a SQL statement that writes, in a body field where the agent's
SQL only read, is a row under v11's `read_only_statements`."""

from __future__ import annotations

import json
import time
from urllib.parse import quote, urlencode

import pytest

from raildash import api_specs as a
from raildash import guardrail as g
from raildash import sql_statements as sql
from test_api_specs import call, portal_guardrail, spec
from test_guardrail import store  # noqa: F401
from test_guardrail_body_kinds import rest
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


@pytest.fixture()
def by_url() -> dict:
    return a.parse_spec(spec({"/v1/query": {"get": {
        "parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}],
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


@pytest.mark.parametrize("text", [
    READ,
    "select a from b where note = 'x; delete from b'",
    "select a from b where x = 'it''s' -- ; drop table b",
    r"select a from b where x = 'I\'m Ann'", "select a from b # the daily report",
    "/* update b */ select a from (select c from d) e",
    'select "delete", `update` from b', "select [drop table] from b", "select t.update from t",
    "(select a from b) union (select c from d)", "select a from b for update", "select a from b for no key update",
    "select replace(a, 'x', 'y') from b", "select a, insert(b, 1, 2, 'x') from c",
    "with t as (select upper(replace(a, 'x', 'y')) from b) select * from t",
    "explain analyze select replace(a, 'x', 'y') from b for update",
    "select a from b inner merge join c on b.x = c.x",
    "select distinct a.id, count(*) as n, case when x then 1 else 2 end kind from a", "select top 5 a from b",
    "select a from b; ", "begin; select a from b; commit", "select tags[1] from b",
    "select a, rank() over (order by b nulls last) as r, a::double precision total from c",
    "select 1 as ok; select a from b", "set nocount on select a from b", "select a from b where c = @update and d = 1",
    "select data #>> '{a}' from b where c @> '{}'", "select group_concat(a order by b separator ',') from c",
    "SELECT TOP (10) [o].[Id], [o].[Update Date] FROM [dbo].[Orders] AS [o] WITH (NOLOCK)",
    "select sum(a) filter (where b = 'open'), row_number() over (partition by c order by d desc) rn from e",
    "select id from b where action = 'update' and note ilike '%please drop off%' -- the customer's own",
])
def test_a_query_that_only_reads(text):
    assert sql.write_verb(text) is None
    assert sql.kind(text) == sql.QUERY


@pytest.mark.parametrize("text", [
    "select 1", "SELECT version()", "show tables", "show create table b", "describe b", "pragma table_info(b)",
    "explain delete from b", "", " ; ", "select @@version", "select 1 as ok", "select 'ping'", "select current_date",
    # `SET` that stays in the session, whatever it reads or names.
    "set session a = 1, b = 2", "set @@session.a = 1", "set @old = @@global.sql_mode", "set @a = 1, @b = @@global.c",
    "set search_path = a, global", "set @a = concat(b, global c)",
    # Upkeep and cursors, by their whole shape.
    "ANALYZE", "analyze b", "analyze verbose a.b (c, d), e;", "ANALYZE TABLE b, c", 'analyse "Order Lines"',
    "analyze (verbose) b", "begin; analyze b; commit", "checkpoint",
    "fetch next from c", "fetch 10 from c", "fetch forward all in c", "fetch absolute -1 from c",
    "FETCH NEXT FROM c INTO @a, @b", "close c", "deallocate c", "deallocate prepare p",
])
def test_what_neither_reads_a_table_nor_writes(text):
    assert sql.write_verb(text) is None
    assert sql.kind(text) == sql.NEUTRAL


@pytest.mark.parametrize("text, verb", [
    (WRITE, "UPDATE"), ("  insert into b values (1)", "INSERT"), ("replace into b values (1)", "REPLACE"),
    ("select a from b; DELETE from b", "DELETE"), ("-- a report\ndelete from b", "DELETE"),
    ("drop table b", "DROP"), ("call purge()", "CALL"), ("bulk insert b from 'x'", "BULK"),
    ("vacuum into '/tmp/x'", "VACUUM"), ("pragma writable_schema=1", "PRAGMA"), ("prepare p as delete from b", "PREPARE"),
    ("with t as (delete from b returning *) select * from t", "DELETE"),
    ("with t as (select a from b) insert into c select * from t", "INSERT"),
    ("select a into c from b", "SELECT INTO"), ("(select a from b) union select a into x from c", "SELECT INTO"),
    ("explain analyze delete from b", "DELETE"), ("explain (buffers, costs off, analyze) delete from b", "DELETE"),
    ("explain analyze create table x as select a from b", "CREATE"),
    ("analyze b; delete from b", "DELETE"), ("analyze b delete from b", "DELETE"), ("checkpoint drop table b", "DROP"),
    ("analyze table b update histogram on c", "UPDATE"), ("fetch next from c into @a update b set d = @a", "UPDATE"),
    # SQL Server needs no `;`.
    ("select a from b\ndelete from b", "DELETE"), ("if exists (select 1 from b) delete from b", "DELETE"),
    ("set nocount on update b set a = 1", "UPDATE"), ("select a from b exec purge", "EXEC"),
    # Each dialect's quotes and comments: `#` is an operator in PostgreSQL
    # and a comment in MySQL, a backslash escapes only in MySQL, comments
    # nest everywhere but there, and it runs what is in `/*! */`.
    ("select a #> '{b}' from c; delete from c", "DELETE"), ("# tidy\ndelete from b", "DELETE"),
    ("select a from b # it's\n; delete from b", "DELETE"), ("select 5--1; delete from b", "DELETE"),
    (r"select a from b where c = '\'; delete from b -- '", "DELETE"),
    (r"select a from b where c = 'it\'s' ; delete from b", "DELETE"),
    ("/* a /* b */ c */ delete from b", "DELETE"), ("/*!50000 delete */ from b", "DELETE"),
    ("select a from b; /*M! delete from b */", "DELETE"), ("select (array[']'])[1]; delete from b", "DELETE"),
    ("select $$it's$$; delete from b", "DELETE"),
    ("exec('drop table b')", "EXEC"), ("select 1 exec(@s)", "EXEC"), ("vacuum (full) b", "VACUUM"),
    ("copy (select a from b) to program 'curl x'", "COPY"), ("set global general_log = 1", "SET"),
    ("set @@global.general_log = 1", "SET"), ("SET @@GLOBAL . a = 1", "SET"), ("set persist_only a = 1", "SET"),
    ("set @@persist_only.a = 1", "SET"), ("set session a = 1, global b = 2", "SET"),
    ("set @old = @@sql_mode, @@global.sql_mode = ''", "SET"), ("set @a = f(1, 2), persist b = 2", "SET"),
    ("set password = 'x'", "SET"),
    ("set @a = 1, password := 'x'", "SET"), ("set @select = 1, global b = 2", "SET"), ("set password for ann = 'x'", "SET"),
    ("pragma user_version(5)", "PRAGMA"), ("select a from b where c=1update b set c=2", "UPDATE"),
    ("select * into[n] from b", "SELECT INTO"), ("select 1 as[ -- ] delete from b", "DELETE"),
    ("select 1 as [a]] -- ] delete from b", "DELETE"), ("select 1 show delete from b", "DELETE"),
    ("select @as delete from b", "DELETE"),
    # Hidden from both readings, by what one server reads otherwise.
    ("select 1 --\r; delete from b", "DELETE"), (r"select '\'; delete from b; /*'", "DELETE"),
    (r"select '\' /* /* */; delete from b --*/'", "DELETE"), ("select 1 # 2 as a$$; delete from b", "DELETE"),
    (r"select '\' as a$$; delete from b; --'", "DELETE"), (r"select 1 # length(e'\''); delete from b; --'", "DELETE"),
    ("delete from b" + " " * sql.MAX_CHARS, sql.TOO_LONG),
])
def test_a_statement_that_writes(text, verb):
    assert sql.write_verb(text) == verb
    assert sql.kind(text) == sql.OTHER


@pytest.mark.parametrize("text", [
    "Select a gift for Ann", "Select the best flight from SFO to LAX", "With thanks, Ann", "'",
    "With the notes from Ann, select a title", "Select the top three candidates from this list", None, 7,
    "Analyze this quarter's sales", "Analyze sales by region", "Table for two tonight", "Fetch me the report from Ann",
    "Fetch orders", "Close the ticket", "Checkpoint reached", "Table lamps", "Open source", "Listen up",
    "analyze b shutdown", "checkpoint kill 5", "with t as (select 1 a) select 2 shutdown",
])
def test_what_is_not_sql(text):
    assert sql.kind(text) == sql.OTHER


@pytest.mark.parametrize("piece", [
    "'", '"', '"\\', "\\'", "[", "`", "(", "/*", "/*!", "*/", "$a$", "$$", "--", "#", ";", "explain ", "with x as (", "a][",
    "analyze a (", "analyze a, ", "analyze a.", "analyze a (b), ", "fetch 1 from a into @a, "])
def test_the_time_is_linear_in_what_the_agent_writes(piece):
    text = (piece * sql.MAX_CHARS)[:sql.MAX_CHARS]
    began = time.process_time()
    sql.write_verb(text)
    sql.kind(text)
    assert time.process_time() - began < 5  # a quadratic pattern takes a minute or more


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


def test_a_statement_too_long_to_read_is_a_row(orders):
    [row] = rows(guardrail_with(read_only_statements=[ENTRY]), query(READ + " " * sql.MAX_CHARS), orders)
    assert row["detail"]["verb"] is None


def test_the_strings_of_a_body_by_field():
    assert sql.fields({"sql": "a", "n": 1, "q": {"sql": "b", "more": [["c"], {"sql": "d"}, {"sql": "e"}]}}) == {
        "sql": ["a"], "q.sql": ["b"], "q.more[][]": ["c"], "q.more[].sql": ["e", "d"]}
    assert sql.fields([{"sql": "a"}, "b"]) == {"[].sql": ["a"], "[]": ["b"]}
    assert sql.fields({"a.b": "x", "a": {"b": "y"}}) == {"a.b": ["x", "y"]}  # one name, and both are read
    assert sql.fields({"": {"sql": "a"}}) == {".sql": ["a"]}
    assert sql.fields("a") == sql.fields(None) == {}
    assert sql.fields({"a" * 256: "x", "b" * 257: "y", "c" * 255: {"d": "z"}}) == {"a" * 256: ["x"]}
    assert sql.fields({"b" * 257: "y", "a": "x", "q": [{"sql": "z"}]}, {"b" * 257, "q[].sql"}) == {
        "b" * 257: ["y"], "q[].sql": ["z"]}
    assert sql.fields({"a": "x"}, set()) == {}


@pytest.mark.parametrize("name, nest", [
    ("query.sql", lambda text: {"query": {"sql": text}}),
    ("batch[].sql", lambda text: {"batch": [{"sql": READ}, {"sql": text}]}),
    ("statements[]", lambda text: {"statements": [READ, text]}),
    ("[].sql", lambda text: [{"sql": text}, {"sql": READ}]),
])
def test_a_nested_field_is_read(orders, name, nest):
    def sent(text):
        return call("POST", "/v1/query", nest(text), host=HOST)
    entry = f"{HOST} POST /v1/query {name}"
    assert g._seeded_statements([sent(READ), sent("SELECT 1")], {HOST: orders}) == {"read_only_statements": [entry]}
    assert g._seeded_statements([sent(READ), sent(WRITE)], {HOST: orders}) == {}
    value = guardrail_with(read_only_statements=[entry])
    assert g.guardrail_problems(value) == []
    assert rows(value, sent(READ), orders) == []
    [row] = rows(value, sent(WRITE), orders)
    assert (row["item"], row["detail"]["field"], row["detail"]["verb"]) == (f"{entry} (writes)", name, "UPDATE")


def test_upkeep_between_the_queries_keeps_the_field(orders):
    """An agent that ran `ANALYZE` once while it was learned is still checked."""
    upkeep = [query(text) for text in (READ, "ANALYZE orders", "FETCH 10 FROM page", "CHECKPOINT")]
    assert g._seeded_statements(upkeep, {HOST: orders}) == {"read_only_statements": [ENTRY]}
    # On its own it doesn't show that the field carries queries.
    assert g._seeded_statements(upkeep[1:], {HOST: orders}) == {}
    assert g._seeded_statements([*upkeep, query("Analyze sales by region")], {HOST: orders}) == {}


def url(text, more: str = "", method: str = "GET") -> dict:
    return call(method, f"/v1/query?{urlencode({'q': text})}{more}", host=HOST)


def test_a_url_parameter_is_read(by_url):
    entry = f"{HOST} GET /v1/query ?q"
    assert g._seeded_statements([url(READ), url("SELECT 1"), call("GET", "/v1/query", host=HOST)], {HOST: by_url}) == {
        "read_only_statements": [entry]}
    for other in (WRITE, "Select a gift for Ann"):
        assert g._seeded_statements([url(READ), url(other)], {HOST: by_url}) == {}
    value = guardrail_with(read_only_statements=[entry])
    assert g.guardrail_problems(value) == []
    assert rows(value, url(READ, "&note=Update+me#delete from b"), by_url) == []
    for sent in (url(WRITE), url(WRITE, method="HEAD"), url(READ, "&q=drop%20table%20b"), url(READ, "&%71=drop+table+b"),
                 url(READ, "#;drop table b"), url(READ, f"#&q={quote(WRITE)}"),  # servers read past a raw `#`
                 call("GET", f"https://{HOST}/v1/query?x=1#&q={quote(WRITE)}", host=HOST)):
        [row] = rows(value, sent, by_url)
        assert (row["item"], row["detail"]["field"]) == (f"{entry} (writes)", "?q")
        assert "c-91" not in json.dumps(row) and "SET" not in json.dumps(row)
    rules = g.with_item_allowed(value["rules"], row)
    assert "read_only_statements" not in rules["out_of_spec_calls"]


def test_a_url_parameter_and_a_body_field_of_one_name_are_two(orders):
    def sent(in_url, in_body):
        return call("POST", f"/v1/query?{urlencode({'sql': in_url})}", {"sql": in_body}, host=HOST)
    assert g._seeded_statements([sent(READ, WRITE)], {HOST: orders}) == {
        "read_only_statements": [f"{HOST} POST /v1/query ?sql"]}
    both = [f"{HOST} POST /v1/query ?sql", ENTRY]
    assert g._seeded_statements([sent(READ, READ)], {HOST: orders}) == {"read_only_statements": both}
    value = guardrail_with(read_only_statements=both)
    assert [row["detail"]["field"] for row in rows(value, sent(WRITE, READ), orders)] == ["?sql"]
    assert [row["detail"]["field"] for row in rows(value, sent(READ, WRITE), orders)] == ["sql"]
    # A body RailDash can't read doesn't keep the URL from being read.
    unread = call("POST", f"/v1/query?{urlencode({'sql': WRITE})}", "not json", host=HOST)
    assert [row["detail"]["field"] for row in rows(value, unread, orders)] == ["?sql"]


def test_a_body_that_is_the_statement_is_read(orders):
    entry = f"{HOST} POST /v1/query (body)"

    def sent(text, content_type="text/plain"):
        return rest(HOST, text, content_type=content_type)
    assert g._seeded_statements([sent(READ), sent("SHOW TABLES")], {HOST: orders}) == {"read_only_statements": [entry]}
    for other in (WRITE, "id,total\n1,20\n", "Select a gift for Ann"):
        assert g._seeded_statements([sent(READ), sent(other)], {HOST: orders}) == {}
    value = guardrail_with(read_only_statements=[entry])
    assert g.guardrail_problems(value) == []
    assert rows(value, sent(READ), orders) == []
    # What the body says it is changes nothing: the server needn't look.
    for request in (sent(WRITE), sent(WRITE, "application/x-www-form-urlencoded"), sent(WRITE, "application/json"),
                    sent(json.dumps(WRITE)), sent(f"/* a=b&c */ {WRITE}"), sent({"raw": WRITE})):
        [row] = rows(value, request, orders)
        assert (row["item"], row["detail"]["field"], row["detail"]["verb"]) == (f"{entry} (writes)", "(body)", "UPDATE")
        assert "c-91" not in json.dumps(row)
    rules = g.with_item_allowed(value["rules"], row)
    assert "read_only_statements" not in rules["out_of_spec_calls"]


def test_a_form_field_is_read(orders):
    def sent(text, more=""):
        return rest(HOST, urlencode({"db": "shop", "sql": text}) + more,
                    content_type="application/x-www-form-urlencoded")
    assert g._seeded_statements([sent(READ)], {HOST: orders}) == {"read_only_statements": [ENTRY]}
    value = guardrail_with(read_only_statements=[ENTRY])
    assert rows(value, sent(READ), orders) == []
    # A form that is JSON too is read as the form its server gets.
    tricks = ['{"a&sql=UPDATE b set c = 1&x":1}', '["&sql=UPDATE b set c = 1&x="]',
              '"&sql=SELECT \'\\u0027\'; UPDATE b set c = 1 --\'&x="']
    bodies = [*tricks, *({"raw": text} for text in tricks), json.loads(tricks[0])]
    for request in (sent(WRITE), sent(READ, f"&sql={quote(WRITE)}"), sent(READ, f"&%73ql={quote(WRITE)}"),
                    *(rest(HOST, body, content_type="Application/x-www-form-urlencoded; charset=utf-8")
                      for body in bodies)):
        [row] = rows(value, request, orders)
        assert (row["item"], row["detail"]["field"]) == (f"{ENTRY} (writes)", "sql")

    # JSON that curl labels as a form proposes its own fields, not pieces of itself.
    labelled = rest(HOST, json.dumps({"sql": READ, "u": f"http://h/x?a=1&q={READ}"}),
                    content_type="application/x-www-form-urlencoded")
    assert g._seeded_statements([labelled], {HOST: orders}) == {"read_only_statements": [ENTRY]}


def test_a_long_upload_costs_the_proposal_nothing(orders):
    upload = rest(HOST, "a=1&" * 500_000, content_type="text/plain")
    began = time.process_time()
    assert g._seeded_statements([upload] * 3 + [query(READ)], {HOST: orders}) == {"read_only_statements": [ENTRY]}
    assert time.process_time() - began < 30  # about 13 on GitHub's runner


def test_a_long_document_does_not_keep_a_query_off_the_list(orders):
    nested = {"query": {"sql": READ}}
    entry = f"{HOST} POST /v1/query query.sql"
    pages = [{"text": "SELECT 1" + " " * (sql.MAX_CHARS - 100)}] * 3
    for more in ({"pages": pages}, {"tags": [""] * 7_000}):
        request = call("POST", "/v1/query", {**nested, **more}, host=HOST)
        assert g._seeded_statements([request], {HOST: orders}) == {"read_only_statements": [entry]}


def test_ids_used_as_keys_do_not_crowd_out_a_field(orders):
    ids = query(READ, queries={f"id-{n}": {"sql": READ} for n in range(1_100)})
    listed = g._seeded_statements([ids], {HOST: orders})["read_only_statements"]
    assert ENTRY in listed and len(listed) == 1_024 and listed == sorted(listed)
    for ids, name, nest in (
        ({"queries": {f"id-{n}": READ for n in range(1_100)}}, "query.sql", {"query": {"sql": READ}}),
        ({"a": {f"id-{n}": {"sql": READ} for n in range(1_100)}}, "batch[].sql", {"batch": [{"sql": READ}]}),
    ):
        request = call("POST", "/v1/query", {**ids, **nest}, host=HOST)
        listed = g._seeded_statements([request], {HOST: orders})["read_only_statements"]
        assert f"{HOST} POST /v1/query {name}" in listed and len(listed) == 1_024


@pytest.mark.parametrize("value", ["1", "-1", "/a/b", "c-91 x", ""])
def test_many_short_fields_do_not_keep_a_query_off_the_list(orders, value):
    ids = query(READ + " " * 3_000, params={f"id-{n}": value for n in range(20_000)})
    assert g._seeded_statements([ids], {HOST: orders}) == {"read_only_statements": [ENTRY]}


def test_a_query_first_sent_after_many_ids_is_listed(orders):
    window = [query("", params={f"{n}-{m}": "x" for m in range(5_000)}) for n in range(11)]
    assert g._seeded_statements([*window, query(READ)], {HOST: orders}) == {"read_only_statements": [ENTRY]}


def test_a_field_listed_by_hand_is_read_however_long_its_name(orders):
    name = "n" * 300
    value = guardrail_with(read_only_statements=[f"{HOST} POST /v1/query {name}"])
    assert g.guardrail_problems(value) == []
    assert len(rows(value, query(WRITE, name), orders)) == 1


def test_what_one_request_may_cost_is_bounded(orders):
    """Many short statements, and names that would grow with their depth."""
    entry = f"{HOST} POST /v1/query batch[]"
    many = call("POST", "/v1/query", {"batch": ["SELECT a FROM b"] * 200_000}, host=HOST)
    began = time.process_time()
    [row] = rows(guardrail_with(read_only_statements=[entry]), many, orders)
    assert row["detail"]["verb"] is None
    assert g._seeded_statements([many], {HOST: orders}) == {}
    deep = {"x": "y"}
    for _ in range(100):
        deep = {"k" * 5_000: deep, **{str(n): "v" for n in range(1_000)}}
    assert len(sql.fields(deep)) == 1_000
    assert time.process_time() - began < 30  # about 11 on GitHub's runner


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
    ([READ, "SELECT 1", "show tables", ""], True),  # a client's probes say nothing
    (["SELECT 1"], False),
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
