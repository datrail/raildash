"""DR-394: two MCP servers on one host with different ports are two servers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from raildash import guardrail as g
from raildash import tool_calls as tc
from raildash.store import Store
from test_guardrail_custody import live, rows, send
from test_guardrail_data_actions import LISTING, _due_now, call, listed, rule, with_data_actions
from test_tool_calls import _asp_with_servers


def at(host, item):
    """A capture of `test_guardrail_data_actions`, sent to another host."""
    item = dict(item)
    item["raw"] = item["raw"].replace("docs.example.com", host)
    return {**item, "host": host}


@pytest.fixture
def store(tmp_path):
    db = Store(tmp_path / "ports.db")
    yield db
    db.close()


@pytest.mark.parametrize(("host", "key"), [
    ("LocalHost:8001", "localhost:8001"), ("localhost", "localhost"), ("localhost:80", "localhost"),
    ("api.example.com:443", "api.example.com"), ("api.example.com.:08443", "api.example.com:8443"),
    ("[::1]:8001", "[::1]:8001"), ("[::1]", "::1"), ("fe80::1:8001", "fe80::1:8001"), ("a:b", "a"),
    ("", None), (None, None),
])
def test_an_endpoint_keeps_a_port_that_is_not_a_default(host, key):
    assert g.endpoint_authority(host) == key


def test_an_entry_without_a_port_covers_every_port_and_one_with_a_port_only_its_own():
    old, new = rule([{"tool": "mcp@localhost/mcp__send", "actions": ["upload"]}],
                    overrides={"mcp@localhost/mcp__sync": ["read"]}), \
        rule([{"tool": "mcp@localhost:8001/mcp__send", "actions": ["upload"]}])
    for port in ("", ":8001", ":8002"):
        assert g.data_action_allowed(old, f"mcp@localhost{port}/mcp__send", "upload")
        assert g._tool_override(old, f"mcp@localhost{port}/mcp__sync") == ["read"]  # noqa: SLF001
        assert g.data_action_allowed(new, f"mcp@localhost{port}/mcp__send", "upload") == (port == ":8001")
    assert g.tool_spellings("mcp@[::1]:8001/mcp__x") == ("mcp@[::1]:8001/mcp__x", "mcp@::1/mcp__x")
    # Only the endpoint's own port: the rest of a name is the server's text.
    assert g.tool_spellings("mcp@localhost/a:1/b__x") == ("mcp@localhost/a:1/b__x",)
    assert g.tool_spellings("mcp__docs:1/x__y") == ("mcp__docs:1/x__y",)


def test_a_tool_allowed_on_one_server_is_a_row_on_the_other(store):
    ref, _ = with_data_actions(store, rule([{"tool": "mcp@localhost:8001/mcp__read_doc", "actions": ["read"]}]))
    live(store)
    send(store, at("localhost:8001", listed()), at("localhost:8001", call("read_doc", {"doc_id": "a"})))
    assert not any(key[0] == "data_actions" for key in rows(store, ref))
    send(store, at("localhost:8002", listed()), at("localhost:8002", call("read_doc", {"doc_id": "a"})))
    [key] = [key for key in rows(store, ref) if key[0] == "data_actions"]
    assert key[1] == "mcp@localhost:8002/mcp__read_doc · read"


def test_one_servers_listing_does_not_vouch_for_the_other(store):
    ref, _ = with_data_actions(store, rule([{"tool": "*", "actions": [
        "read", "upload", "update", "delete", "execute", "unclassified"]}]))
    live(store)
    only_read = at("localhost:8002", listed())
    tools = LISTING["result"]["tools"]
    only_read["raw"] = only_read["raw"].replace(tools[1]["name"], "other_tool")
    send(store, at("localhost:8001", listed()), only_read, at("localhost:8002", call("upload_file", {})))
    _due_now(store)
    live(store)
    assert ("data_actions", "mcp@localhost:8002/mcp__upload_file · not offered by localhost:8002/mcp") in rows(store, ref)


def test_each_server_goes_by_its_own_declared_name(store):
    _asp_with_servers(store, [{"name": "docs", "url": "http://localhost:8001/mcp", "transport": "http"},
                              {"name": "mail", "url": "http://localhost:8002/mcp", "transport": "http"}])
    for port in (8001, 8002, 8003):
        send(store, at(f"localhost:{port}", listed()), at(f"localhost:{port}", call("read_doc", {"doc_id": "a"})))
    assert sorted(row["tool"] for row in store.data_action_rows(["session:s1"])) == [
        "mcp@localhost:8003/mcp__read_doc", "mcp__docs__read_doc", "mcp__mail__read_doc"]


def test_a_database_from_before_gets_the_ports_its_captures_had(tmp_path):
    store = Store(tmp_path / "old.db")
    for host in ("localhost:8001", "docs.example.com"):
        send(store, at(host, listed()), at(host, call("read_doc", {"doc_id": "a"})))
    for table in ("tool_schemas", "data_action_calls", "data_action_pending"):
        store._db.execute(f"UPDATE {table} SET endpoint = replace(endpoint, ':8001', '')")  # noqa: SLF001
    store._db.execute("DELETE FROM settings WHERE key = 'mcp_endpoint_ports_v1'")  # noqa: SLF001
    store._db.commit()  # noqa: SLF001
    store.close()
    for _ in range(2):  # a second open changes nothing
        store = Store(tmp_path / "old.db")
        for table in ("tool_schemas", "data_action_calls"):
            found = {row[0] for row in store._db.execute(f"SELECT endpoint FROM {table}")}  # noqa: SLF001
            assert found == {"localhost:8001/mcp", "docs.example.com/mcp"}
        store.close()


def test_a_url_and_a_request_give_one_key():
    assert tc.endpoint_key({"headers": {"host": "localhost:8001"}, "path": "/mcp?x=1"}) == "localhost:8001/mcp"


def test_sql_that_writes_counts_under_an_entry_without_a_port_and_allow_this_ends_it(store):
    entry = {"tool": "mcp@localhost/mcp__read_doc", "argument": "doc_id"}
    ref, _ = with_data_actions(store, {**rule([{"tool": "mcp@localhost/mcp__read_doc", "actions": ["read"]}]),
                                       "read_only_statements": [entry]})
    live(store)
    send(store, at("localhost:8001", listed()),
         at("localhost:8001", call("read_doc", {"doc_id": "DELETE FROM users WHERE id=1"})))
    [row] = [row for key, row in rows(store, ref).items() if key[0] == "data_actions"]
    assert row["item"] == "mcp@localhost:8001/mcp__read_doc doc_id (writes)" and row["counts"]
    store.allow_guardrail_row(row["row_id"])
    assert not rows(store, ref)[("data_actions", row["item"])]["counts"]
    ported = {**entry, "tool": "mcp@localhost:8001/mcp__read_doc"}
    assert g._argument_listed(ported, [entry]) and not g._argument_listed(entry, [ported])  # noqa: SLF001
    assert g._argument_listed("a POST /q sql", ["a POST /q sql"]) and not g._argument_listed("b", ["a"])  # noqa: SLF001


def test_servers_that_shared_a_row_each_get_their_own_back(tmp_path):
    def captures():
        for port in (8001, 8002):
            yield at(f"localhost:{port}", listed())
            yield at(f"localhost:{port}", call("upload_file", {"content": "aGk=", "extra": "x"}))

    def found(store):
        return [sorted(map(tuple, store._db.execute(query))) for query in (  # noqa: SLF001
            "SELECT endpoint, tool, schema_hash FROM tool_schemas",
            "SELECT endpoint, tool, undeclared, count FROM data_action_calls")]

    store = Store(tmp_path / "shared.db")
    send(store, *captures())
    fresh = found(store)
    # As a release from before kept them: one row for both servers.
    for table in ("tool_schemas", "data_action_calls"):
        store._db.execute(f"DELETE FROM {table} WHERE endpoint = 'localhost:8001/mcp'")  # noqa: SLF001
        store._db.execute(f"UPDATE {table} SET endpoint = 'localhost/mcp'")  # noqa: SLF001
    store._db.execute("DELETE FROM settings WHERE key = 'mcp_endpoint_ports_v1'")  # noqa: SLF001
    store._db.commit()  # noqa: SLF001
    store.close()
    store = Store(tmp_path / "shared.db")
    assert found(store) == fresh and len(fresh[1]) == 2
    store.close()


def test_a_database_that_never_had_data_actions_counts_each_call_once(tmp_path):
    store = Store(tmp_path / "older.db")
    for port in (8001, 8002):
        send(store, at(f"localhost:{port}", listed()), at(f"localhost:{port}", call("read_doc", {"doc_id": "a"})))
    counts = "SELECT endpoint, tool, count FROM data_action_calls ORDER BY 1, 2"
    fresh = list(map(tuple, store._db.execute(counts)))  # noqa: SLF001
    for table in ("tool_schemas", "data_action_calls", "data_action_pending"):
        store._db.execute(f"DELETE FROM {table}")  # noqa: SLF001
    store._db.execute("DELETE FROM settings WHERE key IN ('mcp_endpoint_ports_v1', 'data_actions_backfilled_v1')")  # noqa: SLF001
    store._db.commit()  # noqa: SLF001
    store.close()
    store = Store(tmp_path / "older.db")
    assert list(map(tuple, store._db.execute(counts))) == fresh and len(fresh) == 2  # noqa: SLF001
    store.close()


def test_a_shared_row_leaves_nothing_of_one_server_on_the_other(tmp_path):
    """The last server's row held every server's undeclared arguments, bytes and count."""
    def recorded(store):
        return sorted(tuple(row) for row in store._db.execute(  # noqa: SLF001
            "SELECT endpoint, tool, undeclared, count, bytes_last, bytes_max, bytes_total, kinds "
            "FROM data_action_calls"))

    first, second, garbled = "localhost:8001", "localhost:8002", call("read_doc", {"doc_id": "a"})
    garbled["raw"] = garbled["raw"].replace("jsonrpc", "jsonrpx")
    sent = [at(first, listed()), at(second, listed()),
            at(first, call("read_doc", {"doc_id": "a", "extra": "a long one"})),
            at(second, call("read_doc", {"doc_id": "a"})), at(first, garbled)]
    store = Store(tmp_path / "merged.db")
    send(store, *sent)
    fresh = recorded(store)
    by_server = {row[:2]: row[2:4] for row in fresh}
    assert by_server[(f"{first}/mcp", "read_doc")] == ('["extra"]', 1)
    assert by_server[(f"{second}/mcp", "read_doc")] == ("[]", 1)
    assert (f"{first}/mcp", "(unreadable call)") in by_server
    # As a release from before kept them: one row, with everything both sent.
    db = store._db  # noqa: SLF001
    db.execute("DELETE FROM data_action_calls WHERE endpoint = ? AND tool = 'read_doc'", (f"{first}/mcp",))
    db.execute("""UPDATE data_action_calls SET undeclared = '["extra"]', count = 2, bytes_max = 999,
                  bytes_total = 1999 WHERE tool = 'read_doc'""")
    for table in ("tool_schemas", "data_action_calls"):
        db.execute(f"UPDATE OR REPLACE {table} SET endpoint = 'localhost/mcp'")
    db.execute("DELETE FROM settings WHERE key = 'mcp_endpoint_ports_v1'")
    db.commit()
    store.close()
    for _ in range(2):  # a second open changes nothing
        store = Store(tmp_path / "merged.db")
        assert recorded(store) == fresh
        store.close()


@pytest.mark.parametrize("timestamp", [None, "not a time", "2020-01-01T00:00:00Z", "2999-01-01T00:00:00Z"])
def test_a_call_whose_own_time_is_missing_or_far_off_is_kept(tmp_path, timestamp):
    """Live captures are recorded when they arrive, whatever time they carry."""
    def recorded(store):
        return [sorted(map(tuple, store._db.execute(query))) for query in (  # noqa: SLF001
            "SELECT endpoint, tool FROM tool_schemas",
            "SELECT endpoint, tool, undeclared, schema_known, count FROM data_action_calls")]

    store = Store(tmp_path / "untimed.db")
    send(store, *({**at(f"localhost:{port}", item), "timestamp": timestamp}
                  for port in (8001, 8002) for item in (listed(), call("read_doc", {"doc_id": "a", "extra": "x"}))))
    fresh, db = recorded(store), store._db  # noqa: SLF001
    now = datetime.now(timezone.utc)
    first, last = (store._receive_time(now - timedelta(days=days)) for days in (9, 8))  # noqa: SLF001
    assert len(fresh[1]) == 2
    for table in ("tool_schemas", "data_action_calls"):
        db.execute(f"DELETE FROM {table} WHERE endpoint = 'localhost:8001/mcp'")
        db.execute(f"UPDATE {table} SET endpoint = 'localhost/mcp', first_seen = ?, last_seen = ?", (first, last))
    db.execute("DELETE FROM settings WHERE key = 'mcp_endpoint_ports_v1'")
    db.commit()
    store.close()
    store = Store(tmp_path / "untimed.db")
    assert recorded(store) == fresh
    # The upgrade makes no call look newer or older than its row did.
    seen = store._db.execute("SELECT min(first_seen), max(last_seen) FROM data_action_calls").fetchone()  # noqa: SLF001
    assert first <= seen[0] <= seen[1] <= last
    store.close()


@pytest.mark.parametrize("timestamp", [None, "2999-01-01T00:00:00Z", "2020-01-01T00:00:00Z", "own"])
def test_the_upgrade_reads_each_call_against_the_list_its_server_had_given(tmp_path, timestamp):
    """However old the list is, and whatever the server lists later."""
    def recorded(store):
        return [sorted(map(tuple, store._db.execute(query))) for query in (  # noqa: SLF001
            "SELECT endpoint, tool, schema_hash FROM tool_schemas",
            "SELECT endpoint, tool, undeclared, schema_known, count FROM data_action_calls")]

    first, second = "localhost:8001", "localhost:8002"
    renamed = at(first, listed())
    renamed["raw"] = renamed["raw"].replace("doc_id", "page_id")
    assert renamed["raw"] != at(first, listed())["raw"]
    then = datetime.now(timezone.utc) - timedelta(days=40)
    sent = [at(first, listed()), at(second, listed()), at(first, call("read_doc", {"doc_id": "a"})),
            at(second, call("read_doc", {"doc_id": "a", "extra": "x"})), renamed,
            at(first, call("upload_file", {"content": "aGk="}))]
    store = Store(tmp_path / "relisted.db")
    send(store, *({**item, "timestamp": (then + timedelta(minutes=n)).isoformat() if timestamp == "own" else timestamp}
                  for n, item in enumerate(sent)))
    fresh, db = recorded(store), store._db  # noqa: SLF001
    by_server = {row[:2]: row[2:4] for row in fresh[1]}
    assert by_server[(f"{first}/mcp", "read_doc")] == ("[]", 1)
    assert by_server[(f"{second}/mcp", "read_doc")] == ('["extra"]', 1)
    low, high = (store._receive_time(then + timedelta(minutes=minutes)) for minutes in (0, 10))  # noqa: SLF001
    for table in ("tool_schemas", "data_action_calls"):
        db.execute(f"UPDATE OR REPLACE {table} SET endpoint = 'localhost/mcp', first_seen = ?, last_seen = ?",
                   (low, high))
    db.execute("DELETE FROM settings WHERE key = 'mcp_endpoint_ports_v1'")
    db.commit()
    store.close()
    for _ in range(2):  # a second open changes nothing
        store = Store(tmp_path / "relisted.db")
        assert recorded(store) == fresh
        # The newest list is still the one later calls are read against.
        assert "page_id" in store._endpoint_schema(f"{first}/mcp", "read_doc")["properties"]  # noqa: SLF001
        store.close()
