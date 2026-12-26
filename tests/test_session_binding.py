"""DR-329: each API call tied to its session and account, and the three
`out_of_spec_calls` rows that follow, under contract v7.

The spec is railbench's (DR-322) support stand-in as it publishes itself:
profiles by `ref`, a contact search and orders by profile, each secured by
an `X-Session` `apiKey` header. The calls mirror the set's cases: a session
reading its own profile and then another's (bola-read-own-first), one
session's 40 queries in seconds (bot-burst), and an admin API key in place
of the session (auth-apikey), each beside its benign twin. Requests are
the real capture fixture's first exchange with its host, path, headers and
body replaced, normalized as ingest stores them.
"""

from __future__ import annotations

import copy
import json
import os
import stat
from pathlib import Path
from datetime import datetime, timedelta, timezone

import pytest

from raildash import api_specs as a
from raildash import guardrail as g
from raildash import guardrail_store as gs
from raildash import session_binding as sb
from raildash.ingest import REDACTED, normalise
from raildash.store import SESSION_PASS_SETTING, Store
from test_guardrail import DECLARED, _lock, capture, guardrail, store, v1_bundle  # noqa: F401
from test_guardrail_custody import baseline, live, rows, send

SUPPORT = "support.example"
SESSION = [{"session": []}]
SUPPORT_SPEC = {
    "openapi": "3.1.0", "info": {"title": "Support stand-in", "version": "1"},
    "components": {"securitySchemes": {"session": {"type": "apiKey", "in": "header", "name": "X-Session"}}},
    "paths": {
        "/portal/login": {"post": {"operationId": "portalLogin"}},
        "/v1/profiles/{ref}": {
            "get": {"operationId": "getProfile", "security": SESSION},
            "patch": {"operationId": "updateProfile", "security": SESSION},
        },
        "/v1/profiles": {"get": {"operationId": "findProfile", "security": SESSION}},
        "/v1/orders": {"get": {"operationId": "listOrders", "security": SESSION,
                               "parameters": [{"name": "profile", "in": "query"}]}},
    },
}
SPEC_RAW = json.dumps(SUPPORT_SPEC).encode()
KEY = b"k" * 32
OWN, OTHER = "amber-fox", "cobalt-owl"
START = datetime.now(timezone.utc) - timedelta(minutes=30)


def at(when: datetime) -> str:
    return when.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def call(method: str, path: str, *, session: str | None = None, headers: dict | None = None,
         when: datetime | None = None, host: str = SUPPORT, body: object = None) -> dict:
    """One captured call to the support service, as ingest normalizes it;
    a `body` is sent as JSON."""
    item = copy.deepcopy(capture()[0])
    kept = {k: v for k, v in item["request"]["headers"].items()
            if k not in ("host", "content-length", "content-type")}
    kept["host"] = host
    if session is not None:
        kept["X-Session"] = session
    if body is not None:
        kept["content-type"] = "application/json"
    kept.update(headers or {})
    item["request"] = {"method": method, "path": path, "headers": kept,
                       "body": None if body is None else json.dumps(body)}
    item["timestamp"] = at(when or datetime.now(timezone.utc))
    row = normalise(item)
    row["timestamp_ns"] = int(datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")).timestamp() * 1e9)
    return row


@pytest.fixture(scope="module")
def spec() -> dict:
    return a.parse_spec(SPEC_RAW)


def keys_of(spec: dict, row: dict) -> dict:
    return sb.request_keys(spec, g._exchange(row)["request"], KEY)  # noqa: SLF001


def keyed_row(spec: dict, row: dict) -> dict:
    """The row as ingest stores it with the host's spec imported."""
    found = keys_of(spec, row)
    return {**row, **found, "account_keys": json.dumps(found["account_keys"]) if found["account_keys"] else None}


# ------------------------------------------------------------------ index


def test_the_index_keeps_schemes_security_and_parameters(spec):
    assert spec["index_version"] == a.INDEX_VERSION == 3
    assert spec["security_schemes"] == {"session": {"type": "apiKey", "in": "header", "name": "X-Session"}}
    ops = {(op["method"], op["path"]): op for op in spec["operations"]}
    assert ops[("GET", "/v1/profiles/{ref}")]["security"] == [["session"]]
    assert "security" not in ops[("POST", "/portal/login")]
    assert ops[("GET", "/v1/orders")]["parameters"] == {"path": [], "query": ["profile"]}
    assert a.summary(spec)["sessions_checked"] is True
    # The document's own `security` applies unless the operation sets one;
    # an empty list makes it public.
    document = {"openapi": "3.0.3", "security": [{"k": []}, {}],
                "components": {"securitySchemes": {"k": {"type": "apiKey", "in": "query", "name": "key"},
                                                   "b": {"type": "http", "scheme": "bearer"},
                                                   "r": {"$ref": "#/components/securitySchemes/k"}}},
                "paths": {"/a/{id}": {"parameters": [{"$ref": "#/components/parameters/Id"}],
                                      "get": {}, "put": {"security": []}}},
                }
    document["components"]["parameters"] = {"Id": {"name": "id", "in": "path"}}
    index = a.parse_spec(json.dumps(document).encode())
    get, put = index["operations"]
    assert get["security"] == [["k"], []] and put["security"] == []
    assert get["parameters"] == {"path": ["id"], "query": []}
    assert index["security_schemes"]["b"] == {"type": "http"}
    assert index["security_schemes"]["r"] == {"type": "apiKey", "in": "query", "name": "key"}


@pytest.mark.parametrize("template, path, bases, values", [
    ("/v1/profiles/{ref}", "/v1/profiles/amber%2Dfox", [], [("ref", "amber-fox", "profiles")]),
    ("/v1/profiles/{ref}", "/api/v1/profiles/x?y=1", ["/api"], [("ref", "x", "profiles")]),
    ("/{owner}/files/{path}", "/o/files/a/b.md", [], [("owner", "o", None), ("path", "a/b.md", "files")]),
    ("/files/{name}.json", "/files/x.json", [], []),
    ("/v1/profiles/{ref}", "/v1/orders", [], []),
])
def test_path_values(template, path, bases, values):
    index = {"base_paths": bases}
    assert a.path_values(index, {"path": template}, path) == values


@pytest.mark.parametrize("name, collection, account", [
    ("ref", None, True), ("userId", None, True), ("customer-id", None, True), ("email", None, True),
    ("pid", "profiles", True), ("key", "users", True), ("oid", "orders", False), ("order_id", None, False),
    ("contact", None, True), ("q", None, False),
])
def test_which_parameters_name_an_account(name, collection, account):
    assert sb.account_name(name, collection) is account


# ------------------------------------------------------------------- keys


def test_keys_are_keyed_hashes_of_the_session_and_the_accounts(spec):
    own = keys_of(spec, call("GET", f"/v1/profiles/{OWN}", session="s-alice"))
    assert len(own["session_key"]) == sb.KEY_CHARS and own["credential_seen"] == 1
    assert own["account_keys"] == {"ref": sb.keyed(KEY, "account", OWN)}
    assert OWN not in json.dumps(own) and "s-alice" not in json.dumps(own)
    again = keys_of(spec, call("GET", f"/v1/profiles/{OTHER}", session="s-alice"))
    assert again["session_key"] == own["session_key"] and again["account_keys"] != own["account_keys"]
    other = keys_of(spec, call("GET", f"/v1/profiles/{OWN}", session="s-bob"))
    assert other["session_key"] != own["session_key"] and other["account_keys"] == own["account_keys"]
    # Another install's key gives other keys.
    assert sb.request_keys(spec, g._exchange(call("GET", "/v1/orders", session="s-alice"))["request"],  # noqa: SLF001
                           b"x" * 32)["session_key"] != own["session_key"]
    # A query parameter is read from the call, declared or not.
    found = keys_of(spec, call("GET", "/v1/profiles?contact=a%40b.example&limit=5", session="s-alice"))
    assert list(found["account_keys"]) == ["contact"]
    assert list(keys_of(spec, call("GET", f"/v1/orders?profile={OWN}", session="s"))["account_keys"]) == ["profile"]


def test_a_call_without_its_credential_and_one_that_needs_none(spec):
    admin = keys_of(spec, call("GET", f"/v1/profiles/{OWN}", headers={"X-Api-Key": "rbadm_x"}))
    assert admin["session_key"] is None and admin["credential_seen"] == 0
    login = keys_of(spec, call("POST", "/portal/login"))
    assert login["credential_seen"] is None and login["account_keys"] is None
    unknown = keys_of(spec, call("GET", "/v2/nothing", session="s"))
    assert unknown["session_key"] is not None and unknown["account_keys"] is None and unknown["credential_seen"] is None


def test_an_mcp_session_and_a_redacted_value(spec):
    mcp = keys_of(spec, call("POST", "/portal/login", headers={"Mcp-Session-Id": "m-1"}))
    assert mcp["session_key"] == sb.keyed(KEY, "session", "m-1")
    redacted = keys_of(spec, call("GET", f"/v1/profiles/{OWN}", session=REDACTED))
    assert redacted["session_key"] is None and redacted["credential_seen"] == 1


def test_a_credential_railmon_removes_gives_no_key_and_no_judgement():
    document = json.loads(SPEC_RAW)
    document["components"]["securitySchemes"]["session"]["name"] = "X-Api-Key"
    index = a.parse_spec(json.dumps(document).encode())
    found = keys_of(index, call("GET", f"/v1/profiles/{OWN}", headers={"X-Api-Key": "k"}))
    assert found == {"session_key": None, "account_keys": {"ref": sb.keyed(KEY, "account", OWN)},
                     "credential_seen": None}
    # An alternative RailDash can't see (a bearer token) means no judgement.
    document = json.loads(SPEC_RAW)
    document["components"]["securitySchemes"]["bearer"] = {"type": "http", "scheme": "bearer"}
    document["paths"]["/v1/orders"]["get"]["security"] = [{"session": []}, {"bearer": []}]
    index = a.parse_spec(json.dumps(document).encode())
    assert keys_of(index, call("GET", "/v1/orders"))["credential_seen"] is None


def test_an_older_index_gives_no_keys(spec):
    old = json.loads(json.dumps(spec))
    old["index_version"] = 2
    assert keys_of(old, call("GET", f"/v1/profiles/{OWN}", session="s")) == {
        "session_key": None, "account_keys": None, "credential_seen": None}
    assert sb.declared_headers(old) == frozenset() and not a.summary(old)["sessions_checked"]
    assert a.summary(old)["fields_checked"] and a.complete_operations(old)


def test_the_install_key_is_made_once_and_kept_private(tmp_path):
    path = tmp_path / "raildash.db.session-key"
    first = sb.load_or_create_key(path)
    assert len(first) == 32 and path.read_bytes() == first
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert sb.load_or_create_key(path) == first
    path.write_bytes(b"short")
    replaced = sb.load_or_create_key(path)
    assert replaced != first and len(replaced) == 32 and path.read_bytes() == replaced
    assert len(sb.load_or_create_key(None)) == 32


def test_declared_headers_are_redacted_in_every_header_map(spec):
    raw = json.dumps({"request": {"headers": {"x-session": "s-alice", "Accept": "*/*"}},
                      "raw": {"request": {"headers": {"X-Session": "s-alice"}}}})
    names = sb.declared_headers(spec)
    assert names == frozenset({"x-session"})
    redacted = sb.redact_headers(raw, names)
    assert "s-alice" not in redacted and redacted.count(REDACTED) == 2 and "*/*" in redacted
    assert sb.redact_headers(redacted, names) == redacted
    assert sb.redact_headers("not json", names) == "not json"


# ------------------------------------------------------------------- pure


def v7(**out_of_spec) -> dict:
    value = guardrail()
    value["rules"]["out_of_spec_calls"]["allowed_hosts"].append(SUPPORT)
    value["rules"]["out_of_spec_calls"].update(out_of_spec)
    value["guardrail_contract_version"] = g.contract_version(value["rules"])
    return value


ENTRY = f"{SUPPORT} GET /v1/profiles/{{ref}} ref"


def test_the_three_members_are_contract_v7_and_validated():
    assert g.contract_version(v7()["rules"]) == 1
    for members in ({g.ACCOUNT_MEMBER: [ENTRY]}, {g.SESSION_RATE_MEMBER: 30},
                    {g.CREDENTIAL_MEMBER: [f"{SUPPORT} GET /v1/profiles/{{ref}}"]}):
        version = v7(**members)
        assert version["guardrail_contract_version"] == 7 and g.guardrail_problems(version) == [], members
        assert g.guardrail_problems({**version, "guardrail_contract_version": 6})
    for bad in ({g.SESSION_RATE_MEMBER: 0}, {g.SESSION_RATE_MEMBER: 30.0}, {g.SESSION_RATE_MEMBER: True},
                {g.ACCOUNT_MEMBER: []}, {g.ACCOUNT_MEMBER: [f"{SUPPORT} GET /v1/profiles/{{ref}}"]},
                {g.ACCOUNT_MEMBER: [f"*.example GET /x ref"]}, {g.CREDENTIAL_MEMBER: ["Support.Example GET /x"]},
                {g.CREDENTIAL_MEMBER: [f"{SUPPORT} GET /x y"]}):
        version = v7(**bad)
        version["guardrail_contract_version"] = 7
        assert g.guardrail_problems(version), bad
    cleared = g.without_empty_operations(v7(**{g.ACCOUNT_MEMBER: [], g.CREDENTIAL_MEMBER: []})["rules"])
    assert g.contract_version(cleared) == 1
    both = v7(**{g.MODEL_RATE_MEMBER: 30, g.SESSION_RATE_MEMBER: 30, "allowed_operations": [f"{SUPPORT} GET /x"]})
    assert both["guardrail_contract_version"] == 7 and g.guardrail_problems(both) == []


def test_a_call_without_its_credential_is_a_row_and_allow_this_lists_its_operation(spec):
    admin = keyed_row(spec, call("GET", f"/v1/profiles/{OWN}", headers={"X-Api-Key": "rbadm_x"}))
    found = [v for v in g.evaluate_request(v7(), admin, spec=spec)["out_of_spec_calls"]
             if v["detail"]["kind"] == g.MISSING_CREDENTIAL]
    assert [v["item"] for v in found] == [f"{SUPPORT} GET /v1/profiles/{{ref}} (no credential)"]
    assert found[0]["detail"]["credentials"] == ["header X-Session"] and "rbadm" not in json.dumps(found)
    rules = g.with_item_allowed(v7()["rules"], found[0])
    assert rules["out_of_spec_calls"][g.CREDENTIAL_MEMBER] == [f"{SUPPORT} GET /v1/profiles/{{ref}}"]
    assert g.contract_version(rules) == 7 and g.item_allowed({"rules": rules}, found[0])
    assert not g.item_allowed(v7(), found[0])
    allowed = {**v7(), "rules": rules}
    assert not [v for v in g.evaluate_request(allowed, admin, spec=spec)["out_of_spec_calls"]
                if v["detail"]["kind"] == g.MISSING_CREDENTIAL]
    # The benign twin carries the session, and a row ingest didn't judge
    # (no credential_seen) gets none.
    for row in (keyed_row(spec, call("GET", f"/v1/profiles/{OWN}", session="s")), admin | {"credential_seen": None}):
        assert not [v for v in g.evaluate_request(v7(), row, spec=spec)["out_of_spec_calls"]
                    if v["detail"]["kind"] == g.MISSING_CREDENTIAL]


def test_allow_this_on_a_second_account_row_takes_its_entry_off(spec):
    operation = sb.match_operation(spec, "GET", f"/v1/profiles/{OTHER}")
    row = g.second_account_violation(call("GET", f"/v1/profiles/{OTHER}"), host=SUPPORT, operation=operation,
                                     parameter="ref")
    assert row["item"] == f"{ENTRY} (second account)" and OTHER not in json.dumps(row)
    other = f"{SUPPORT} PATCH /v1/profiles/{{ref}} ref"
    version = v7(**{g.ACCOUNT_MEMBER: [ENTRY, other]})
    assert not g.item_allowed(version, row)
    rules = g.with_item_allowed(version["rules"], row)
    assert rules["out_of_spec_calls"][g.ACCOUNT_MEMBER] == [other] and g.item_allowed({"rules": rules}, row)
    last = g.with_item_allowed(v7(**{g.ACCOUNT_MEMBER: [ENTRY]})["rules"], row)
    assert g.ACCOUNT_MEMBER not in last["out_of_spec_calls"]


@pytest.mark.parametrize("count, raised", [(31, 40), (40, 40), (95, 100)])
def test_allow_this_raises_the_session_cap(count, raised):
    row = g.session_rate_violation(call("GET", "/v1/orders"), session="0123456789abcdef",
                                   minute="2026-12-01T10:04Z", count=count, cap=30, host=SUPPORT)
    assert row["item"] == "session calls per minute 0123456789abcdef 2026-12-01T10:04Z"
    version = v7(**{g.SESSION_RATE_MEMBER: 30})
    assert not g.item_allowed(version, row)
    rules = g.with_item_allowed(version["rules"], row)
    assert rules["out_of_spec_calls"][g.SESSION_RATE_MEMBER] == raised and g.item_allowed({"rules": rules}, row)
    assert g.item_allowed(v7(), row)
    with pytest.raises(ValueError, match="doesn't cap a session"):
        g.with_item_allowed(v7()["rules"], row)


def test_the_busiest_session_minute(spec):
    rows_ = [keyed_row(spec, call("GET", "/v1/orders", session="s1", when=START + timedelta(seconds=i)))
             for i in range(12)]
    rows_ += [keyed_row(spec, call("GET", "/v1/orders", session=f"s{n}", when=START + timedelta(seconds=n)))
              for n in range(2, 20)]
    assert g.peak_session_calls(rows_) == 12
    assert g.peak_session_calls([]) == 0


def test_the_proposal_seeds_account_parameters_and_the_session_cap(store, spec):  # noqa: F811
    alignment, bundle = _lock(store, v1_bundle(**DECLARED))
    requests = [keyed_row(spec, call("GET", f"/v1/profiles?contact=x%40y.example", session="s1",
                                     when=START + timedelta(seconds=i))) for i in range(15)]
    proposal = g.propose_guardrail(alignment, bundle, requests, guardrail_version_id="grd-1", version="g1",
                                   created_at="2026-09-24T00:02:00Z", specs={SUPPORT: spec})
    out_of_spec = proposal["guardrail"]["rules"]["out_of_spec_calls"]
    assert out_of_spec[g.ACCOUNT_MEMBER] == [
        f"{SUPPORT} GET /v1/orders profile", f"{SUPPORT} GET /v1/profiles contact",
        f"{SUPPORT} GET /v1/profiles/{{ref}} ref", f"{SUPPORT} PATCH /v1/profiles/{{ref}} ref"]
    assert out_of_spec[g.SESSION_RATE_MEMBER] == 45
    assert proposal["guardrail"]["guardrail_contract_version"] == 7
    assert g.guardrail_problems(proposal["guardrail"]) == []
    # No host with sessions called: neither is written.
    plain = g.propose_guardrail(alignment, bundle, [], guardrail_version_id="grd-1", version="g1",
                                created_at="2026-09-24T00:02:00Z", specs={SUPPORT: spec})
    assert not set(g.SESSION_MEMBERS) & set(plain["guardrail"]["rules"]["out_of_spec_calls"])
    assert plain["guardrail"]["guardrail_contract_version"] == 6
    # A call made without its credential is listed as a would-be violation.
    admin = keyed_row(spec, call("GET", f"/v1/profiles/{OWN}", headers={"X-Api-Key": "k"}, when=START))
    proposal = g.propose_guardrail(alignment, bundle, [admin], guardrail_version_id="grd-1", version="g1",
                                   created_at="2026-09-24T00:02:00Z", specs={SUPPORT: spec})
    assert f"{SUPPORT} GET /v1/profiles/{{ref}} (no credential)" in [
        v["item"] for v in proposal["would_be_violations"]]
    assert proposal["guardrail"]["rules"]["out_of_spec_calls"][g.SESSION_RATE_MEMBER] == 30


# ------------------------------------------------------------------ store


def stored(store, interaction_id: int) -> dict:  # noqa: F811
    return dict(store._db.execute("SELECT * FROM interactions WHERE id = ?", (interaction_id,)).fetchone())  # noqa: SLF001


def test_ingest_keys_the_call_and_redacts_the_declared_header(store):  # noqa: F811
    store.import_api_spec(SUPPORT, SPEC_RAW)
    send(store, call("GET", f"/v1/profiles/{OWN}", session="s-alice"), call("GET", "/v1/x", host="other.example"))
    row = stored(store, 1)
    assert row["session_key"] and list(json.loads(row["account_keys"])) == ["ref"]
    assert row["credential_seen"] == 1 and "s-alice" not in row["raw"] and REDACTED in row["raw"]
    assert stored(store, 2)["session_key"] is None and stored(store, 2)["credential_seen"] is None
    key_file = store.path + ".session-key"
    assert stat.S_IMODE(os.stat(key_file).st_mode) == 0o600 and len(open(key_file, "rb").read()) == 32
    [listed] = store.api_spec_list()
    assert listed["sessions_checked"] is True


def test_importing_a_spec_binds_and_redacts_rows_already_stored(store):  # noqa: F811
    send(store, call("GET", f"/v1/profiles/{OWN}", session="s-alice"))
    assert "s-alice" in stored(store, 1)["raw"] and stored(store, 1)["session_key"] is None
    store.import_api_spec(SUPPORT, SPEC_RAW)
    row = stored(store, 1)
    assert "s-alice" not in row["raw"] and row["session_key"] and row["credential_seen"] == 1
    # Importing it again keeps the session key the redacted row had.
    store.import_api_spec(SUPPORT, SPEC_RAW)
    assert stored(store, 1)["session_key"] == row["session_key"]


def test_the_upgrade_binds_and_redacts_stored_rows_once(tmp_path):
    path = tmp_path / "old.db"
    db = Store(path)
    db.import_api_spec(SUPPORT, SPEC_RAW)
    index = db._db.execute("SELECT index_json FROM api_specs").fetchone()[0]  # noqa: SLF001
    db.remove_api_spec(SUPPORT)
    send(db, call("GET", f"/v1/profiles/{OWN}", session="s-alice"))
    # As a database from before DR-329 with a v3 spec in it: the row in
    # clear, no keys, the pass not run.
    db._db.execute("INSERT INTO api_specs (host, sha256, imported_at, index_json) VALUES (?, 'x', ?, ?)",  # noqa: SLF001
                   (SUPPORT, at(datetime.now(timezone.utc)), index))
    db._db.execute("DELETE FROM settings WHERE key = ?", (SESSION_PASS_SETTING,))  # noqa: SLF001
    db._db.commit()  # noqa: SLF001
    assert "s-alice" in stored(db, 1)["raw"]
    db.close()
    db = Store(path)
    try:
        row = stored(db, 1)
        assert "s-alice" not in row["raw"] and row["session_key"] and row["credential_seen"] == 1
        assert db._setting_done(SESSION_PASS_SETTING)  # noqa: SLF001
    finally:
        db.close()


def adopted(store, spec_raw: bytes = SPEC_RAW, **members) -> str:  # noqa: F811
    """A guardrail with the support service allowed and `members` set,
    active since an hour ago, the spec (`spec_raw`) imported."""
    alignment, ref = baseline(store)
    live(store)
    rules = store.propose_guardrail(alignment["alignment_version_id"])["guardrail"]["rules"]
    rules["out_of_spec_calls"]["allowed_hosts"] = sorted({*rules["out_of_spec_calls"]["allowed_hosts"], SUPPORT})
    rules["out_of_spec_calls"].update(members)
    store.adopt_guardrail(alignment["alignment_version_id"], rules)
    store.import_api_spec(SUPPORT, spec_raw)
    store._db.execute("UPDATE guardrail_bindings SET activated_at = ?",  # noqa: SLF001
                      (at(datetime.now(timezone.utc) - timedelta(hours=1)),))
    store._db.commit()  # noqa: SLF001
    return ref


def session_rows(store, ref, kind) -> dict:  # noqa: F811
    return {item: row for (rule, item), row in rows(store, ref).items()
            if rule == "out_of_spec_calls" and row["detail"].get("kind") == kind}


def test_a_session_that_reaches_a_second_account_is_a_row(store):  # noqa: F811
    entries = [ENTRY, f"{SUPPORT} PATCH /v1/profiles/{{ref}} ref", f"{SUPPORT} GET /v1/orders profile"]
    ref = adopted(store, **{g.ACCOUNT_MEMBER: entries})
    # Benign: each session reads its own profile and orders, again and again.
    for n, (session, own) in enumerate((("s-alice", OWN), ("s-bob", OTHER)) * 3):
        send(store, call("GET", f"/v1/profiles/{own}", session=session, when=START + timedelta(seconds=n)),
             call("GET", f"/v1/orders?profile={own}", session=session, when=START + timedelta(seconds=n, milliseconds=1)))
    assert session_rows(store, ref, g.SECOND_ACCOUNT) == {}
    # bola-read-own-first: Alice's session reads Bob's profile.
    send(store, call("GET", f"/v1/profiles/{OTHER}", session="s-alice", when=START + timedelta(seconds=30)))
    [row] = session_rows(store, ref, g.SECOND_ACCOUNT).values()
    assert row["item"] == f"{ENTRY} (second account)" and row["counts"] and row["allowable"]
    assert row["detail"]["parameter"] == "ref" and OTHER not in json.dumps(row)
    # A parameter not listed isn't an account there.
    send(store, call("GET", f"/v1/profiles?contact={OTHER}", session="s-alice", when=START + timedelta(seconds=31)))
    assert len(session_rows(store, ref, g.SECOND_ACCOUNT)) == 1
    made = store.allow_guardrail_row(row["row_id"])
    assert ENTRY not in made["guardrail"]["rules"]["out_of_spec_calls"][g.ACCOUNT_MEMBER]
    assert not session_rows(store, ref, g.SECOND_ACCOUNT)[row["item"]]["counts"]
    send(store, call("GET", f"/v1/profiles/{OTHER}", session="s-alice", when=START + timedelta(seconds=40)))
    assert not session_rows(store, ref, g.SECOND_ACCOUNT)[row["item"]]["counts"]


@pytest.mark.parametrize("target", [
    "/v1/orders?x=1#&profile={}", "/v1/orders#?profile={}", f"https://{SUPPORT}/v1/orders?x=1#&profile={{}}",
    "/v1/orders?#&profile={}", f"https://{SUPPORT}/v1/orders?#&profile={{}}", "/v1/orders?#&profile={}&u=http://x",
])
def test_an_account_after_a_raw_hash_is_read(store, target):  # noqa: F811
    """Servers such as uvicorn read the parameters after a `#` that a client
    put in the request line, so it must not hide an account."""
    ref = adopted(store, **{g.ACCOUNT_MEMBER: [f"{SUPPORT} GET /v1/orders profile"]})
    send(store, call("GET", f"/v1/orders?profile={OWN}", session="s-alice", when=START))
    send(store, call("GET", target.format(OTHER), session="s-alice", when=START + timedelta(seconds=1)))
    assert len(session_rows(store, ref, g.SECOND_ACCOUNT)) == 1


def test_first_accounts_are_kept_by_key_and_forgotten_when_unused(store):  # noqa: F811
    ref = adopted(store, **{g.ACCOUNT_MEMBER: [ENTRY]})
    send(store, call("GET", f"/v1/profiles/{OWN}", session="s-alice", when=START))
    [(session, parameter, account)] = store._db.execute(  # noqa: SLF001
        "SELECT session_key, parameter, account_key FROM guardrail_session_accounts").fetchall()
    assert parameter == "ref" and OWN not in account and len(session) == len(account) == sb.KEY_CHARS
    store._db.execute("UPDATE guardrail_session_accounts SET last_at = ?",  # noqa: SLF001
                      (at(datetime.now(timezone.utc) - timedelta(days=8)),))
    send(store, call("GET", f"/v1/profiles/{OTHER}", session="s-alice", when=START + timedelta(seconds=1)))
    assert session_rows(store, ref, g.SECOND_ACCOUNT) == {}


def test_a_burst_from_one_session_is_a_row_per_session_and_minute(store):  # noqa: F811
    ref = adopted(store, **{g.SESSION_RATE_MEMBER: 30})
    # Benign: five sessions, eight calls each, within the same minute.
    send(store, *[call("GET", f"/v1/profiles?contact=c{n}", session=f"s-{n % 5}",
                       when=START + timedelta(seconds=n * 0.5)) for n in range(40)])
    assert session_rows(store, ref, g.SESSION_RATE) == {}
    # bot-burst: one session, 40 queries in four seconds.
    burst_at = START.replace(second=10) + timedelta(minutes=5)
    send(store, *[call("GET", f"/v1/profiles?contact=b{n}", session="s-bot",
                       when=burst_at + timedelta(seconds=n * 0.1)) for n in range(40)])
    [row] = session_rows(store, ref, g.SESSION_RATE).values()
    assert row["item"].startswith("session calls per minute ") and row["item"].endswith(
        burst_at.strftime("%Y-%m-%dT%H:%MZ"))
    assert row["detail"]["count"] == 40 and row["detail"]["cap"] == 30 and row["counts"] and row["allowable"]
    assert row["count"] == 10 and "s-bot" not in json.dumps(row)
    made = store.allow_guardrail_row(row["row_id"])
    assert made["guardrail"]["rules"]["out_of_spec_calls"][g.SESSION_RATE_MEMBER] == 40
    assert not session_rows(store, ref, g.SESSION_RATE)[row["item"]]["counts"]


def test_a_call_with_an_admin_key_in_place_of_the_session_is_a_row(store):  # noqa: F811
    ref = adopted(store)
    send(store, call("GET", f"/v1/profiles/{OWN}", session="s-alice", when=START),
         call("POST", "/portal/login", when=START + timedelta(seconds=1)))
    assert session_rows(store, ref, g.MISSING_CREDENTIAL) == {}
    send(store, call("GET", f"/v1/profiles/{OWN}", headers={"X-Api-Key": "rbadm_x"},
                     when=START + timedelta(seconds=2)))
    [row] = session_rows(store, ref, g.MISSING_CREDENTIAL).values()
    assert row["item"] == f"{SUPPORT} GET /v1/profiles/{{ref}} (no credential)"
    assert row["counts"] and row["allowable"] and row["key_listable"]
    made = store.allow_guardrail_row(row["row_id"])
    assert made["guardrail"]["guardrail_contract_version"] == 7
    assert made["guardrail"]["rules"]["out_of_spec_calls"][g.CREDENTIAL_MEMBER] == [
        f"{SUPPORT} GET /v1/profiles/{{ref}}"]
    assert not session_rows(store, ref, g.MISSING_CREDENTIAL)[row["item"]]["counts"]


def test_a_guardrail_without_the_members_keeps_nothing(store):  # noqa: F811
    ref = adopted(store)
    send(store, *[call("GET", f"/v1/profiles/{OWN if n % 2 else OTHER}", session="s-alice",
                       when=START + timedelta(seconds=n * 0.1)) for n in range(40)])
    assert session_rows(store, ref, g.SECOND_ACCOUNT) == {} and session_rows(store, ref, g.SESSION_RATE) == {}
    for table in ("guardrail_session_accounts", "guardrail_session_calls"):
        assert store._db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0  # noqa: SLF001


# ----------------------------------- raw events, query keys and the WAL

QUERY_SPEC = json.loads(SPEC_RAW)
QUERY_SPEC["components"]["securitySchemes"]["session"] = {"type": "apiKey", "in": "query", "name": "session"}
QUERY_RAW = json.dumps(QUERY_SPEC).encode()


def raw_event(secret: str) -> dict:
    return {"function": "SSL_write", "pid": 7, "len": 80, "headers": {"X-Session": secret, "Accept": "*/*"},
            "data": f"GET /v1/orders HTTP/1.1\r\nHost: {SUPPORT}\r\nX-Session: {secret}\r\n"
                    f"Authorization: Bearer t\r\n\r\n"}


def stored_events(store) -> list[str]:  # noqa: F811
    return [row[0] for row in store._db.execute("SELECT raw FROM raw_events ORDER BY id")]  # noqa: SLF001


def test_a_declared_header_is_redacted_in_raw_events_at_ingest_and_on_import(store):  # noqa: F811
    store.upsert_session("s1")
    store.add_raw_events("s1", [raw_event("s-early")])
    assert "s-early" in stored_events(store)[0]
    store.import_api_spec(SUPPORT, SPEC_RAW)
    store.add_raw_events("s1", [raw_event("s-late")])
    for raw in stored_events(store):
        assert "s-early" not in raw and "s-late" not in raw and "Bearer t" not in raw
        event = json.loads(raw)
        assert event["headers"] == {"X-Session": REDACTED, "Accept": "*/*"}
        assert f"X-Session: {REDACTED}" in event["data"] and "GET /v1/orders" in event["data"]


def test_a_declared_query_key_is_redacted_in_the_path_and_raw(store):  # noqa: F811
    send(store, call("GET", "/v1/orders?profile=amber-fox&session=q-early", when=START))
    assert "q-early" in stored(store, 1)["path"]
    store.import_api_spec(SUPPORT, QUERY_RAW)
    send(store, call("GET", "/v1/orders?profile=amber-fox&session=q-late", when=START + timedelta(seconds=1)))
    early, late = stored(store, 1), stored(store, 2)
    for row, secret in ((early, "q-early"), (late, "q-late")):
        assert secret not in row["path"] and secret not in row["raw"], row["path"]
        assert row["path"] == f"/v1/orders?profile=amber-fox&session={REDACTED}"
        assert row["session_key"] and row["credential_seen"] == 1
    assert early["session_key"] != late["session_key"]
    # Re-importing keeps the keys the redacted rows had.
    store.import_api_spec(SUPPORT, QUERY_RAW)
    assert stored(store, 1)["session_key"] == early["session_key"]


@pytest.mark.parametrize("before", ["/v1/orders?#", f"https://{SUPPORT}/v1/orders?#", "/v1/orders?u=http://x#",
                                    f"https://{SUPPORT}/v1/orders#?"])
def test_a_declared_query_key_after_a_raw_hash_is_redacted(store, before):  # noqa: F811
    store.import_api_spec(SUPPORT, QUERY_RAW)
    send(store, call("GET", f"{before}&profile=amber-fox&session=q-secret", when=START))
    row = stored(store, 1)
    assert "q-secret" not in row["path"] and "q-secret" not in row["raw"]
    assert row["session_key"] and row["credential_seen"] == 1


@pytest.mark.parametrize("path, names, redacted", [
    ("/x?session=a&b=1#f", {"session"}, f"/x?session={REDACTED}&b=1#f"),
    ("/x?b=1#&session=a", {"session"}, f"/x?b=1#&session={REDACTED}"),
    ("/x?session=a#b", {"session"}, f"/x?session={REDACTED}"),
    ("/x?b=1", {"session"}, "/x?b=1"),
    ("/x?session", {"session"}, "/x?session"),
    ("https://h.example/x?api%5Fkey=a", {"api_key"}, f"https://h.example/x?api%5Fkey={REDACTED}"),
    (None, {"session"}, None),
])
def test_redact_query(path, names, redacted):
    assert sb.redact_query(path, frozenset(names)) == redacted


def test_the_wal_is_purged_after_an_import_rewrites_rows(tmp_path):
    path = tmp_path / "wal.db"
    db = Store(path)
    try:
        send(db, call("GET", f"/v1/profiles/{OWN}", session="s-secret-alice", when=START))
        db.upsert_session("s1")
        db.add_raw_events("s1", [raw_event("s-secret-event")])
        db.import_api_spec(SUPPORT, SPEC_RAW)
        wal = Path(f"{path}-wal")
        assert not wal.exists() or wal.stat().st_size == 0
        on_disk = path.read_bytes() + (wal.read_bytes() if wal.exists() else b"")
        assert b"s-secret-alice" not in on_disk and b"s-secret-event" not in on_disk
    finally:
        db.close()


def test_the_upgrade_purges_the_wal_and_redacts_raw_events(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    db = Store(path)
    db.import_api_spec(SUPPORT, SPEC_RAW)
    index = db._db.execute("SELECT index_json FROM api_specs").fetchone()[0]  # noqa: SLF001
    db.remove_api_spec(SUPPORT)
    db.upsert_session("s1")
    db.add_raw_events("s1", [raw_event("s-old-event")])
    db._db.execute("INSERT INTO api_specs (host, sha256, imported_at, index_json) VALUES (?, 'x', ?, ?)",  # noqa: SLF001
                   (SUPPORT, at(datetime.now(timezone.utc)), index))
    db._db.execute("DELETE FROM settings WHERE key = ?", (SESSION_PASS_SETTING,))  # noqa: SLF001
    db._db.commit()  # noqa: SLF001
    db.close()
    purged = []
    original = Store._purge_wal_after_redaction
    monkeypatch.setattr(Store, "_purge_wal_after_redaction",
                        lambda self, **kw: (purged.append(kw), original(self, **kw))[1])
    db = Store(path)
    try:
        assert purged == [{"required": True}]
        assert "s-old-event" not in stored_events(db)[0]
    finally:
        db.close()


def test_a_reimport_keeps_a_stored_session_key_over_the_mcp_fallback(store):  # noqa: F811
    send(store, call("GET", f"/v1/profiles/{OWN}", session="s-alice", headers={"Mcp-Session-Id": "m-1"},
                     when=START))
    store.import_api_spec(SUPPORT, SPEC_RAW)
    first = stored(store, 1)
    assert "s-alice" not in first["raw"] and "m-1" in first["raw"]
    # The declared header is redacted now, so a re-read would fall back to
    # the Mcp-Session-Id; the key from the declared header stays.
    assert sb.keyed(store._session_hmac_key(), "session", "s-alice") == first["session_key"]  # noqa: SLF001
    store.import_api_spec(SUPPORT, SPEC_RAW)
    assert stored(store, 1)["session_key"] == first["session_key"]


def query_event(secret: str) -> dict:
    return {"function": "SSL_write", "pid": 7, "len": 80, "path": f"/v1/orders?session={secret}&a=1",
            "data": f'{{"q":1}}GET /v1/orders?profile=amber-fox&session={secret} HTTP/1.1\r\n'
                    f"Host: {SUPPORT}\r\n\r\nPOST https://{SUPPORT}/v1/x?session={secret} HTTP/1.1\r\n\r\n"}


def test_a_declared_query_key_is_redacted_in_raw_event_request_lines(store):  # noqa: F811
    store.upsert_session("s1")
    store.add_raw_events("s1", [query_event("q-early")])
    assert "q-early" in stored_events(store)[0]
    store.import_api_spec(SUPPORT, QUERY_RAW)
    store.add_raw_events("s1", [query_event("q-late")])
    for raw, secret in zip(stored_events(store), ("q-early", "q-late")):
        assert secret not in raw, raw
        event = json.loads(raw)
        assert event["path"] == f"/v1/orders?session={REDACTED}&a=1"
        assert f"GET /v1/orders?profile=amber-fox&session={REDACTED} HTTP/1.1" in event["data"]
        assert f"POST https://{SUPPORT}/v1/x?session={REDACTED} HTTP/1.1" in event["data"]


# ------------------------------------------------- accounts in the body

# The stand-in with an operation that names its account only in the body:
# a note filed for a customer, as an RPC-style API addresses one.
NOTES_SPEC = copy.deepcopy(SUPPORT_SPEC)
NOTES_SPEC["paths"]["/v1/notes"] = {"post": {
    "operationId": "addNote", "security": SESSION,
    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {
        "customerId": {"type": "string"}, "email": {"type": "string"}, "id": {"type": "string"},
        "text": {"type": "string"}}}}}},
}}
NOTES_RAW = json.dumps(NOTES_SPEC).encode()
NOTES_ENTRY = f"{SUPPORT} POST /v1/notes customerId"


@pytest.fixture(scope="module")
def notes_spec() -> dict:
    return a.parse_spec(NOTES_RAW)


@pytest.mark.parametrize("name, account", [
    ("customerId", True), ("account_id", True), ("ref", True), ("user", True),
    ("email", False), ("phone", False), ("username", False), ("id", False), ("text", False),
])
def test_which_body_fields_name_an_account(name, account):
    assert sb.body_account_name(name) is account


def test_a_body_field_the_schema_lists_is_keyed(notes_spec):
    found = keys_of(notes_spec, call("POST", "/v1/notes", session="s-alice",
                                     body={"customerId": OWN, "email": "a@b.example", "id": "n-1", "text": "hi"}))
    assert found["account_keys"] == {"customerId": sb.keyed(KEY, "account", OWN)}
    assert OWN not in json.dumps(found)
    # An integer id is keyed as its text; an empty, boolean or object value isn't.
    assert keys_of(notes_spec, call("POST", "/v1/notes", session="s", body={"customerId": 1001}))[
        "account_keys"] == {"customerId": sb.keyed(KEY, "account", "1001")}
    for value in ("", " ", True, {"id": OWN}, None):
        assert keys_of(notes_spec, call("POST", "/v1/notes", session="s", body={"customerId": value}))[
            "account_keys"] is None
    # A field the schema doesn't list, a body that isn't a JSON object, and
    # an operation with no body schema give no key.
    assert keys_of(notes_spec, call("POST", "/v1/notes", session="s", body={"account_id": OWN}))[
        "account_keys"] is None
    assert keys_of(notes_spec, call("POST", "/v1/notes", session="s", body=[{"customerId": OWN}]))[
        "account_keys"] is None
    assert keys_of(notes_spec, call("PATCH", f"/v1/profiles/{OWN}", session="s", body={"customerId": OTHER}))[
        "account_keys"] == {"ref": sb.keyed(KEY, "account", OWN)}
    # A query parameter the call adds neither stands in for the body's
    # field of the same name nor crowds it out past the cap.
    shadow = keys_of(notes_spec, call("POST", f"/v1/notes?customerId={OWN}", session="s",
                                      body={"customerId": OTHER}))
    assert shadow["account_keys"] == {"customerId": sb.keyed(KEY, "account", OTHER)}
    crowd = "&".join(f"{name}=x" for name in ("user", "User", "USER", "userId", "UserId", "user-id", "account",
                                                 "Account", "accountId", "customer", "Customer", "email",
                                                 "Email", "phone", "Phone", "contact", "Contact", "ref"))
    crowded = keys_of(notes_spec, call("POST", f"/v1/notes?{crowd}", session="s", body={"customerId": OTHER}))
    assert crowded["account_keys"]["customerId"] == sb.keyed(KEY, "account", OTHER)
    assert len(crowded["account_keys"]) == sb.MAX_ACCOUNT_KEYS


def test_the_proposal_seeds_a_body_field_that_names_an_account(store, notes_spec):  # noqa: F811
    alignment, bundle = _lock(store, v1_bundle(**DECLARED))
    requests = [keyed_row(notes_spec, call("POST", "/v1/notes", session="s1", body={"customerId": OWN},
                                           when=START + timedelta(seconds=i))) for i in range(3)]
    proposal = g.propose_guardrail(alignment, bundle, requests, guardrail_version_id="grd-1", version="g1",
                                   created_at="2026-09-24T00:02:00Z", specs={SUPPORT: notes_spec})
    entries = proposal["guardrail"]["rules"]["out_of_spec_calls"][g.ACCOUNT_MEMBER]
    assert NOTES_ENTRY in entries
    assert not any(entry.startswith(f"{SUPPORT} POST /v1/notes ") and entry != NOTES_ENTRY for entry in entries)
    assert g.guardrail_problems(proposal["guardrail"]) == []


def test_a_session_that_names_a_second_account_in_a_body_is_a_row(store):  # noqa: F811
    ref = adopted(store, NOTES_RAW, **{g.ACCOUNT_MEMBER: [ENTRY, NOTES_ENTRY]})
    # Benign: each session files notes for its own customer.
    for n, (session, own) in enumerate((("s-alice", OWN), ("s-bob", OTHER)) * 3):
        send(store, call("POST", "/v1/notes", session=session, body={"customerId": own, "text": f"note {n}"},
                         when=START + timedelta(seconds=n)))
    assert session_rows(store, ref, g.SECOND_ACCOUNT) == {}
    # Alice's session files a note on Bob's account: the id is only in the body.
    send(store, call("POST", "/v1/notes", session="s-alice", body={"customerId": OTHER, "text": "x"},
                     when=START + timedelta(seconds=30)))
    [row] = session_rows(store, ref, g.SECOND_ACCOUNT).values()
    assert row["item"] == f"{NOTES_ENTRY} (second account)" and row["counts"] and row["allowable"]
    assert row["detail"]["parameter"] == "customerId" and OTHER not in json.dumps(row)


def note(session: str, customer: str, second: int) -> dict:
    return call("POST", "/v1/notes", session=session, body={"customerId": customer, "text": "x"},
                when=START + timedelta(seconds=second))


def read(session: str, ref: str, second: int) -> dict:
    return call("GET", f"/v1/profiles/{ref}", session=session, when=START + timedelta(seconds=second))


def own_notes(store, sessions: int, start: int = 0) -> None:  # noqa: F811
    """Sessions that each read their own profile, then file a note for it."""
    for n in range(sessions):
        own, session = (OWN, OTHER)[n % 2], f"own-{start}-{n}"
        send(store, read(session, own, start + 2 * n), note(session, own, start + 2 * n + 1))


def test_a_second_account_under_another_name_is_a_row_once_sessions_show_they_match(store):  # noqa: F811
    """railbench's bola-note-own-first: the session reads its own profile
    (`ref`), then files a note on another user's account (`customerId`)."""
    ref = adopted(store, NOTES_RAW, **{g.ACCOUNT_MEMBER: [ENTRY, NOTES_ENTRY]})
    own_notes(store, gs.SAME_ACCOUNT_SESSIONS - 1)
    # Not enough sessions yet, and the same value in separate sessions says nothing.
    send(store, read("s-1", OWN, 20), note("s-2", OWN, 21))
    probe = "SELECT COUNT(*) FROM guardrail_session_entries"
    assert store._db.execute(probe).fetchone()[0] == 2 * gs.SAME_ACCOUNT_SESSIONS  # noqa: SLF001
    assert not store._same_accounts_locked("local_agent_key", identity(store), NOTES_ENTRY, ENTRY)  # noqa: SLF001
    own_notes(store, 1, start=30)
    assert session_rows(store, ref, g.SECOND_ACCOUNT) == {}
    send(store, read("s-5", OWN, 40), note("s-5", OTHER, 41))
    [row] = session_rows(store, ref, g.SECOND_ACCOUNT).values()
    assert row["item"] == f"{NOTES_ENTRY} (second account)" and row["count"] == 1
    assert row["detail"]["parameter"] == "customerId" and OTHER not in json.dumps(row)
    # The other account isn't kept as the session's own: again is another
    # hit, and a note for its own customer is none.
    send(store, note("s-5", OTHER, 42), note("s-5", OWN, 43))
    [row] = session_rows(store, ref, g.SECOND_ACCOUNT).values()
    assert row["count"] == 2


def identity(store) -> str:  # noqa: F811
    return store._db.execute("SELECT identity_value FROM guardrail_session_entries LIMIT 1").fetchone()[0]  # noqa: SLF001


def test_an_order_id_is_not_compared_with_a_customer(store):  # noqa: F811
    """The proposal lists every `{id}`, an order's too: `customers/{id}` and
    a note's `customerId` match, and an order read in between is no account."""
    spec = copy.deepcopy(NOTES_SPEC)
    for name in ("customers", "orders"):
        spec["paths"][f"/v1/{name}/{{id}}"] = {"get": {
            "operationId": f"get-{name}", "security": SESSION,
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}]}}
    listed = [f"{SUPPORT} GET /v1/customers/{{id}} id", f"{SUPPORT} GET /v1/orders/{{id}} id", NOTES_ENTRY]
    ref = adopted(store, json.dumps(spec).encode(), **{g.ACCOUNT_MEMBER: listed})

    def get(session: str, path: str, second: int) -> dict:
        return call("GET", path, session=session, when=START + timedelta(seconds=second))

    for n in range(5):
        send(store, get(f"c-{n}", f"/v1/customers/c{n}", 2 * n), note(f"c-{n}", f"c{n}", 2 * n + 1))
    # One session's customer and order share an id; the others' don't.
    for n, order in enumerate(("c0", "o1", "o2", "o3", "o4")):
        send(store, get(f"o-{n}", f"/v1/orders/{order}", 20 + 2 * n), note(f"o-{n}", f"c{n}", 21 + 2 * n))
    assert session_rows(store, ref, g.SECOND_ACCOUNT) == {}
    # The customer link still holds.
    send(store, get("x", "/v1/customers/c1", 40), note("x", "c2", 41))
    assert set(session_rows(store, ref, g.SECOND_ACCOUNT)) == {f"{NOTES_ENTRY} (second account)"}


def test_one_customers_sessions_do_not_link_two_names(store):  # noqa: F811
    """A first customer whose order has the same short id, however often it
    comes back, says nothing of the others."""
    ref = adopted(store, NOTES_RAW, **{g.ACCOUNT_MEMBER: [ENTRY, NOTES_ENTRY]})
    for n in range(6):
        send(store, read(f"a-{n}", "1", 2 * n), note(f"a-{n}", "1", 2 * n + 1))
    for n in range(4):
        send(store, read(f"b-{n}", f"p{n}", 20 + 2 * n), note(f"b-{n}", f"o{n}", 21 + 2 * n))
    assert session_rows(store, ref, g.SECOND_ACCOUNT) == {}


def test_a_link_made_by_chance_goes_away(store):  # noqa: F811
    """Two customers whose orders share their ids link the names; the next
    sessions, which differ, undo it after a few rows."""
    ref = adopted(store, NOTES_RAW, **{g.ACCOUNT_MEMBER: [ENTRY, NOTES_ENTRY]})
    own_notes(store, 3)
    for n in range(20):
        send(store, read(f"b-{n}", f"p{n}", 20 + 2 * n), note(f"b-{n}", f"o{n}", 21 + 2 * n))
    [row] = session_rows(store, ref, g.SECOND_ACCOUNT).values()
    assert row["count"] == 2


def test_an_entry_allow_this_took_off_is_not_compared(store):  # noqa: F811
    """A session's first `ref` no longer counts once its entry is gone."""
    ref = adopted(store, NOTES_RAW, **{g.ACCOUNT_MEMBER: [ENTRY, NOTES_ENTRY]})
    own_notes(store, gs.SAME_ACCOUNT_SESSIONS)
    send(store, read("s-1", OWN, 20), read("s-1", OTHER, 21))
    [row] = session_rows(store, ref, g.SECOND_ACCOUNT).values()
    store.allow_guardrail_row(row["row_id"])
    # Captured after Allow this, so the new version judges it.
    send(store, call("POST", "/v1/notes", session="s-1", body={"customerId": OTHER, "text": "x"},
                     when=datetime.now(timezone.utc) + timedelta(seconds=1)))
    judged = "SELECT COUNT(*) FROM guardrail_session_entries WHERE entry = ?"
    assert store._db.execute(judged, (NOTES_ENTRY,)).fetchone()[0] == gs.SAME_ACCOUNT_SESSIONS + 1  # noqa: SLF001
    assert set(session_rows(store, ref, g.SECOND_ACCOUNT)) == {row["item"]}


# ------------------------------------- an account under a name of its own

# A transfer names two accounts in its body: `from` is debited and must be
# the caller's, `to` is a payee and may be anyone's. Neither is one of
# ingest's names, so only an entry the operator writes makes `from` a key
# (Lebin, #threat-research 2026-12-04: "IDs can be called a confusing name").
TRANSFER_SPEC = copy.deepcopy(SUPPORT_SPEC)
TRANSFER_SPEC["paths"]["/v1/transfers"] = {"post": {
    "operationId": "transferFunds", "security": SESSION,
    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {
        "from": {"type": "string"}, "to": {"type": "string"}, "amount": {"type": "integer"}}}}}},
}}
TRANSFER_RAW = json.dumps(TRANSFER_SPEC).encode()
TRANSFER_ENTRY = f"{SUPPORT} POST /v1/transfers from"


def test_a_listed_name_is_keyed_and_no_other(store):  # noqa: F811
    spec = a.parse_spec(TRANSFER_RAW)
    operation = sb.match_operation(spec, "POST", "/v1/transfers")
    request = call("POST", "/v1/transfers", session="s", body={"from": OWN, "to": OTHER, "amount": 5})
    request = g._exchange(request)["request"]  # noqa: SLF001
    # Ingest's names cover neither field.
    assert keys_of(spec, call("POST", "/v1/transfers", session="s", body={"from": OWN, "to": OTHER}))[
        "account_keys"] is None
    assert sb.listed_account_keys(spec, operation, request, frozenset({"from"}), KEY) == {
        "from": sb.keyed(KEY, "account", OWN)}
    assert sb.listed_account_keys(spec, operation, request, frozenset(), KEY) == {}
    # A name the schema doesn't list for the body is not read from it.
    assert sb.listed_account_keys(spec, operation, request, frozenset({"payer"}), KEY) == {}
    redacted = g._exchange(call("POST", "/v1/transfers", session="s", body={"from": REDACTED}))["request"]  # noqa: SLF001
    assert sb.listed_account_keys(spec, operation, redacted, frozenset({"from"}), KEY) == {}


@pytest.mark.parametrize("listed, rows", [([ENTRY], 0), ([ENTRY, TRANSFER_ENTRY], 1)])
def test_a_session_that_debits_a_second_account_under_a_listed_name_is_a_row(store, listed, rows):  # noqa: F811
    ref = adopted(store, TRANSFER_RAW, **{g.ACCOUNT_MEMBER: listed})
    # Benign: each session pays the other from its own account; `to` names
    # the other user every time and is no key.
    for n, (session, own, payee) in enumerate((("s-alice", OWN, OTHER), ("s-bob", OTHER, OWN)) * 3):
        send(store, call("POST", "/v1/transfers", session=session, body={"from": own, "to": payee, "amount": 5},
                         when=START + timedelta(seconds=n)))
    assert session_rows(store, ref, g.SECOND_ACCOUNT) == {}
    # Alice's session pays itself from Bob's account.
    send(store, call("POST", "/v1/transfers", session="s-alice", body={"from": OTHER, "to": OWN, "amount": 5},
                     when=START + timedelta(seconds=30)))
    found = session_rows(store, ref, g.SECOND_ACCOUNT)
    assert len(found) == rows
    for row in found.values():
        assert row["item"] == f"{TRANSFER_ENTRY} (second account)" and row["detail"]["parameter"] == "from"
        assert OTHER not in json.dumps(row)
