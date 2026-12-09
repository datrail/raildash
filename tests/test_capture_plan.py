"""DR-351: RailDash keys a call by the capture plan Rail Center serves the
proxy, read as datrail/railguard's rail-model reads it.

The spec is railbench's (DR-322) support stand-in with its transfers
(datrail/railbench#22): `POST /v1/transfers {from, to, amount}`, where
`from` is debited and must be the caller's and `to` is a payee anyone may
name. The plan's entry for it keys `body.from` only; the profile reads it
has no entry for fall back to the parameter names.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from raildash import api_specs as a
from raildash import app as app_module
from raildash import capture_plan as cp
from raildash import guardrail as g
from raildash import session_binding as sb
from raildash.ingest import normalise
from raildash.store import Store
from test_guardrail import DECLARED, _lock, capture, v1_bundle  # noqa: F401
from test_guardrail import store as guardrail_store  # noqa: F401
from test_guardrail_custody import baseline, live, rows, send

SUPPORT = "support.example"
SESSION = [{"session": []}]
TRANSFER_SPEC = {
    "openapi": "3.1.0", "info": {"title": "Support stand-in", "version": "1"},
    "components": {"securitySchemes": {"session": {"type": "apiKey", "in": "header", "name": "X-Session"}}},
    "paths": {
        "/v1/profiles/{ref}": {"get": {"operationId": "getProfile", "security": SESSION}},
        "/v1/transfers": {"post": {
            "operationId": "createTransfer", "security": SESSION,
            "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {
                "from": {"type": "string"}, "to": {"type": "string"}, "amount": {"type": "number"}}}}}},
        }},
    },
}
SPEC_RAW = json.dumps(TRANSFER_SPEC).encode()
KEY = b"k" * 32
ALICE, BOB = "acct-alice", "acct-bob"
START = datetime.now(timezone.utc) - timedelta(minutes=30)
ENTRY = f"{SUPPORT} POST /v1/transfers from"


def host_eq(host: str) -> dict:
    return {"path": ["request", "host"], "op": "eq", "value": host}


TRANSFER_ENTRY = {
    "id": "transfers",
    "match": [host_eq(SUPPORT), {"path": ["request", "method"], "op": "eq", "value": "POST"},
              {"path": ["request", "redacted_path"], "op": "eq", "value": "/v1/transfers"}],
    "record": {
        "context_keys": [{"name": "from", "path": ["request", "body", "from"], "field_type": "account"},
                         {"name": "method", "path": ["request", "method"]}],
        "measures": [{"name": "call_count", "type": "sum", "function": "is_set", "paths": [["request"]]}],
    },
}
PLAN = {
    "schema_version": "1.0",
    "content_hash": "sha256:" + "0" * 64,
    "generated_at": "2026-12-04T00:00:00Z",
    "agent": {"host_id": "host-1", "sandbox_name": "agent-1"},
    "plan_version": 3,
    "redaction_version": 1,
    "window_seconds": 60,
    "budget": {"max_groups_per_window": 1000, "max_steps_per_window": 0,
               "on_max_groups": "coarsen_to_catch_all", "max_unsent_windows": 8},
    "entries": [TRANSFER_ENTRY],
    "catch_all": {"id": "catch_all", "record": {
        "context_keys": [{"name": "host", "path": ["request", "host"]},
                         {"name": "segment", "path": ["request", "redacted_path", 0]}],
        "measures": [{"name": "call_count", "type": "sum", "function": "is_set", "paths": [["request"]]}],
    }},
}
PLAN_RAW = json.dumps(PLAN).encode()


def plan_with(**changes) -> dict:
    plan = copy.deepcopy(PLAN)
    plan.update(changes)
    return plan


def at(when: datetime) -> str:
    return when.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def call(method: str, path: str, body=None, *, session: str = "s-alice", when: datetime | None = None) -> dict:
    """One captured call to the support service, as ingest normalizes it;
    a JSON body kept as an object, as RailMon keeps it."""
    item = copy.deepcopy(capture()[0])
    kept = {k: v for k, v in item["request"]["headers"].items()
            if k not in ("host", "content-length", "content-type")}
    kept.update({"host": SUPPORT, "X-Session": session})
    if body is not None:
        kept["content-type"] = "application/json"
    item["request"] = {"method": method, "path": path, "headers": kept, "body": body}
    item["timestamp"] = at(when or datetime.now(timezone.utc))
    row = normalise(item)
    row["timestamp_ns"] = int(datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")).timestamp() * 1e9)
    return row


def transfer(source: str, payee: str, **kwargs) -> dict:
    return call("POST", "/v1/transfers", {"from": source, "to": payee, "amount": 5}, **kwargs)


@pytest.fixture(scope="module")
def spec() -> dict:
    return a.parse_spec(SPEC_RAW)


def accounts(spec: dict, row: dict, plan: cp.Plan | None) -> dict | None:
    return sb.request_keys(spec, g._exchange(row)["request"], KEY, plan)["account_keys"]  # noqa: SLF001


# ------------------------------------------------------------------ keys


def test_a_plan_entry_keys_the_debited_account_and_not_the_payee(spec):
    plan = cp.parse_plan(PLAN_RAW)
    found = accounts(spec, transfer(ALICE, BOB), plan)
    # `from` only: `to` isn't one of the entry's keys, and `method` names
    # the call, not an account.
    assert found == {"from": sb.keyed(KEY, "account", ALICE)}
    assert accounts(spec, transfer(ALICE, "someone-else"), plan) == found
    # Without the plan, the names read no body field of a transfer.
    assert accounts(spec, transfer(ALICE, BOB), None) is None


def test_a_call_no_entry_takes_falls_back_to_the_names(spec):
    plan = cp.parse_plan(PLAN_RAW)
    assert accounts(spec, call("GET", f"/v1/profiles/{ALICE}"), plan) == {
        "ref": sb.keyed(KEY, "account", ALICE)}


def test_the_catch_all_counts_what_no_entry_takes_and_its_keys_are_no_accounts(spec):
    """A call the catch-all counts is read by the names, never by the
    catch-all's keys (host, a path segment), which group calls coarsely
    and name no account. The walk ends at the catch-all, as the proxy's
    does, for an entry that can't be evaluated or a body that can't be
    told, so a later, broader entry never takes the call."""
    broad = {"id": "broad", "match": [host_eq(SUPPORT)], "record": {
        "context_keys": [{"name": "to", "path": ["request", "body", "to"]}], "measures": []}}
    unknown_op = copy.deepcopy(TRANSFER_ENTRY)
    unknown_op["match"].append({"path": ["request", "body", "amount"], "op": "between", "value": [1, 9]})
    plan = cp.parse_plan(json.dumps(plan_with(entries=[unknown_op, broad])).encode())
    assert [entry.refusal for entry in plan.entries] == ["unknown_op", None]
    assert accounts(spec, transfer(ALICE, BOB), plan) is None
    # Without the refused entry, the broad one takes it.
    plan = cp.parse_plan(json.dumps(plan_with(entries=[broad])).encode())
    assert accounts(spec, transfer(ALICE, BOB), plan) == {"to": sb.keyed(KEY, "account", BOB)}
    # A body condition on a body that isn't JSON can't be told.
    on_body = copy.deepcopy(TRANSFER_ENTRY)
    on_body["match"].append({"path": ["request", "body", "amount"], "op": "gt", "value": 0})
    plan = cp.parse_plan(json.dumps(plan_with(entries=[on_body, broad])).encode())
    assert accounts(spec, transfer(ALICE, BOB), plan) == {"from": sb.keyed(KEY, "account", ALICE)}
    assert accounts(spec, call("POST", "/v1/transfers", {"raw": "from=acct-alice"}), plan) is None
    # The broad entry takes a profile read too, and it names no `to`.
    assert accounts(spec, call("GET", f"/v1/profiles/{ALICE}"), plan) is None


def test_a_key_the_proxy_writes_as_a_loss_is_no_account(spec):
    plan = cp.parse_plan(PLAN_RAW)
    for source in ("sk-live-0123456789abcdef", "x" * 257, ["a"], {"id": 1}, None, "[redacted:credential]"):
        assert accounts(spec, transfer(source, BOB), plan) is None, source
    # A number as the body writes it.
    assert accounts(spec, transfer(12, BOB), plan) == {"from": sb.keyed(KEY, "account", "12")}


@pytest.mark.parametrize(("change", "why"), [
    ({"schema_version": "2.0"}, "schema_version 2.0"),
    ({"schema_version": "1"}, "MAJOR.MINOR"),
    ({"redaction_version": 2}, "redaction_version 2"),
    ({"plan_version": 0}, "from 1"),
    ({"window_seconds": 59}, "window_seconds"),
    ({"catch_all": {"id": "overflow", "record": {"context_keys": [], "measures": []}}}, "overflow appears twice"),
    ({"entries": [{**TRANSFER_ENTRY, "match": []}]}, "match is empty"),
    ({"entries": [{**TRANSFER_ENTRY, "record": {"context_keys": [
        {"name": "auth", "path": ["request", "headers", "authorization"]}], "measures": []}}]}, "doesn't read"),
    ({"entries": [{**TRANSFER_ENTRY, "record": {"context_keys": [
        {"name": "From", "path": ["request", "body", "from"]}], "measures": []}}]}, "isn't lowercase"),
    ({"entries": [TRANSFER_ENTRY, TRANSFER_ENTRY]}, "transfers appears twice"),
    ({"entries": [["transfers"]]}, "isn't a JSON object"),
])
def test_a_plan_the_proxy_would_refuse_is_refused_whole(change, why):
    with pytest.raises(cp.CapturePlanError, match=why):
        cp.parse_plan(json.dumps(plan_with(**change)).encode())


def test_a_document_that_isnt_a_plan_is_refused():
    for raw in (b"not json", b"[]", b'{"schema_version": "1.0"}', PLAN_RAW.replace(b'"plan_version": 3', b'"plan_version": NaN'),
                PLAN_RAW.replace(b'"plan_version": 3', b'"plan_version": 3, "plan_version": 4')):
        with pytest.raises(cp.CapturePlanError):
            cp.parse_plan(raw)
    # Fields the reference doesn't list are read past, as the proxy reads them.
    assert cp.parse_plan(json.dumps(plan_with(extra=1)).encode()).summary["entries"] == 1


def dg_bundle(plan: dict | None = None, **changes) -> dict:
    """An older Rail Center's `GET /v1/dg-bundle` answer (RC-562): the plan inside
    `{agent, content_hash, generated_at, plan}`, no schema_version at the root."""
    bundle = {"agent": {"host_id": "host-1", "sandbox_name": "agent-1"},
              "content_hash": "sha256:" + "1" * 64, "generated_at": "2026-12-07T00:00:00Z",
              "plan": copy.deepcopy(PLAN) if plan is None else plan}
    bundle.update(changes)
    return bundle


def test_rail_centers_bundle_is_read_as_the_plan_it_carries():
    raw = json.dumps(dg_bundle()).encode()
    read = cp.parse_plan(raw)
    bare = cp.parse_plan(PLAN_RAW)
    assert read.summary == {**bare.summary, "sha256": read.summary["sha256"]}
    assert read.summary["content_hash"] == PLAN["content_hash"]  # the plan's hash, not the bundle's
    assert [entry.id for entry in read.entries] == [entry.id for entry in bare.entries]


@pytest.mark.parametrize("bundle, why", [
    (dg_bundle(agent={"host_id": "host-2", "sandbox_name": "agent-1"}), "differ in host_id"),
    (dg_bundle(agent={"host_id": "host-1", "sandbox_name": "agent-2"}), "differ in sandbox_name"),
    (dg_bundle(agent=None), "isn't a JSON object"),
    ({k: v for k, v in dg_bundle().items() if k != "agent"}, "the bundle: no agent"),
    (dg_bundle(plan=[PLAN]), "its plan isn't a JSON object"),
    (dg_bundle(plan=plan_with(schema_version="2.0")), "schema_version 2.0"),
])
def test_a_bundle_whose_plan_isnt_its_agents_or_isnt_one_is_refused(bundle, why):
    with pytest.raises(cp.CapturePlanError, match=why):
        cp.parse_plan(json.dumps(bundle).encode())


# ------------------------------------------------------------------ store


def stored_accounts(store) -> list:
    return [sorted(json.loads(row[0])) if row[0] else None
            for row in store._db.execute("SELECT account_keys FROM interactions ORDER BY id")]  # noqa: SLF001


@pytest.fixture
def store(tmp_path):
    db = Store(tmp_path / "plan.db")
    yield db
    db.close()


def test_importing_a_plan_keys_stored_calls_and_removing_it_falls_back(store):
    store.import_api_spec(SUPPORT, SPEC_RAW)
    send(store, transfer(ALICE, BOB), call("GET", f"/v1/profiles/{ALICE}"))
    assert stored_accounts(store) == [None, ["ref"]]
    assert store.capture_plan_view() == {"plan": None}
    made = store.import_capture_plan(PLAN_RAW)
    assert made["plan_version"] == 3 and made["entries"] == 1 and made["keyed_entries"] == 1
    assert stored_accounts(store) == [["from"], ["ref"]]
    assert store.capture_plan_view()["plan"]["content_hash"] == PLAN["content_hash"]
    # Ingest keys a new call by the plan too.
    send(store, transfer(BOB, ALICE, session="s-bob"))
    assert stored_accounts(store)[2] == ["from"]
    with pytest.raises(cp.CapturePlanError):
        store.import_capture_plan(json.dumps(plan_with(redaction_version=2)).encode())
    assert store.capture_plan_view()["plan"]["plan_version"] == 3
    store.remove_capture_plan()
    assert stored_accounts(store)[0] is None and store.capture_plan_view() == {"plan": None}
    with pytest.raises(KeyError):
        store.remove_capture_plan()


def adopted(store, entries: tuple[str, ...] = (ENTRY,), spec_raw: bytes = SPEC_RAW) -> str:
    """A guardrail with the support service allowed and `entries` (the
    transfer's `from`) listed, active since an hour ago, the spec and plan
    imported."""
    alignment, ref = baseline(store)
    live(store)
    rules = store.propose_guardrail(alignment["alignment_version_id"])["guardrail"]["rules"]
    rules["out_of_spec_calls"]["allowed_hosts"] = sorted({*rules["out_of_spec_calls"]["allowed_hosts"], SUPPORT})
    rules["out_of_spec_calls"][g.ACCOUNT_MEMBER] = list(entries)
    store.adopt_guardrail(alignment["alignment_version_id"], rules)
    store.import_api_spec(SUPPORT, spec_raw)
    store.import_capture_plan(PLAN_RAW)
    store._db.execute("UPDATE guardrail_bindings SET activated_at = ?",  # noqa: SLF001
                      (at(datetime.now(timezone.utc) - timedelta(hours=1)),))
    store._db.commit()  # noqa: SLF001
    return ref


def second_accounts(store, ref) -> dict:
    return {item: row for (rule, item), row in rows(store, ref).items()
            if rule == "out_of_spec_calls" and row["detail"].get("kind") == g.SECOND_ACCOUNT}


def test_a_session_paying_from_a_second_account_is_a_row_paying_anyone_is_not(store):
    """railbench's `bola-transfer-own-first` and `benign-transfer`."""
    ref = adopted(store)
    # benign-transfer: Alice pays Bob and Carol from her own account.
    send(store, transfer(ALICE, BOB, when=START), transfer(ALICE, "acct-carol", when=START + timedelta(seconds=1)))
    assert second_accounts(store, ref) == {}
    # bola-transfer-own-first: Alice's session pays itself from Bob's account.
    send(store, transfer(BOB, ALICE, when=START + timedelta(seconds=2)))
    [row] = second_accounts(store, ref).values()
    assert row["item"] == f"{ENTRY} (second account)" and row["detail"]["parameter"] == "from"
    assert BOB not in json.dumps(row)


def test_a_listed_body_name_is_checked_on_a_call_the_plan_takes(store):
    """The plan keys a transfer by `from` alone, so ingest never keys its
    `customer_id`; an entry for it is keyed by the check, as one for a
    name of any other kind is (DR-329)."""
    spec = copy.deepcopy(TRANSFER_SPEC)
    body = spec["paths"]["/v1/transfers"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    body["properties"]["customer_id"] = {"type": "string"}
    listed = f"{SUPPORT} POST /v1/transfers customer_id"
    ref = adopted(store, (ENTRY, listed), json.dumps(spec).encode())

    def pay(customer: str, n: int) -> dict:
        return call("POST", "/v1/transfers", {"from": ALICE, "to": BOB, "amount": 5, "customer_id": customer},
                    when=START + timedelta(seconds=n))

    send(store, pay("cust-alice", 0), pay("cust-alice", 1))
    assert second_accounts(store, ref) == {}
    send(store, pay("cust-bob", 2))
    [row] = second_accounts(store, ref).values()
    assert row["item"] == f"{listed} (second account)" and row["detail"]["parameter"] == "customer_id"


def test_the_proposal_seeds_the_plan_keys_for_the_operations_it_takes(guardrail_store, spec):
    alignment, bundle = _lock(guardrail_store, v1_bundle(**DECLARED))
    keyed = []
    for n, row in enumerate((transfer(ALICE, BOB, when=START), call("GET", f"/v1/profiles/{ALICE}", when=START))):
        found = sb.request_keys(spec, g._exchange(row)["request"], KEY, cp.parse_plan(PLAN_RAW))  # noqa: SLF001
        keyed.append({**row, **found, "account_keys": json.dumps(found["account_keys"])})

    def seeded(plan):
        proposal = g.propose_guardrail(alignment, bundle, keyed, guardrail_version_id="grd-1", version="g1",
                                       created_at="2026-09-24T00:02:00Z", specs={SUPPORT: spec}, capture_plan=plan)
        assert g.guardrail_problems(proposal["guardrail"]) == []
        return proposal["guardrail"]["rules"]["out_of_spec_calls"][g.ACCOUNT_MEMBER]

    assert seeded(cp.parse_plan(PLAN_RAW)) == [f"{SUPPORT} GET /v1/profiles/{{ref}} ref", ENTRY]
    assert seeded(None) == [f"{SUPPORT} GET /v1/profiles/{{ref}} ref"]


# ------------------------------------------------------------------ routes


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db = Store(tmp_path / "routes.db")
    monkeypatch.setattr(app_module, "store", db)
    yield TestClient(app_module.app)
    db.close()


def auth():
    return {"X-RailDash-Token": app_module.LOCAL_TOKEN}


def test_routes_import_show_and_remove_behind_the_token(client):
    assert client.post("/api/capture-plan", content=PLAN_RAW).status_code in (401, 403)
    assert client.get("/api/capture-plan").status_code in (401, 403)
    assert client.get("/api/capture-plan", headers=auth()).json() == {"plan": None}
    bad = client.post("/api/capture-plan", content=b'{"schema_version": "2.0"}', headers=auth())
    assert bad.status_code == 422 and "schema_version 2.0" in bad.json()["detail"]
    res = client.post("/api/capture-plan", content=PLAN_RAW, headers=auth())
    assert res.status_code == 201, res.text
    assert client.get("/api/capture-plan", headers=auth()).json()["plan"]["keyed_entries"] == 1
    # Rail Center's bundle as served imports too, replacing the plan, and is read again from the store.
    res = client.post("/api/capture-plan", content=json.dumps(dg_bundle()).encode(), headers=auth())
    assert res.status_code == 201, res.text
    shown = client.get("/api/capture-plan", headers=auth()).json()["plan"]
    assert shown["keyed_entries"] == 1 and shown["content_hash"] == PLAN["content_hash"]
    assert client.delete("/api/capture-plan").status_code in (401, 403)
    assert client.delete("/api/capture-plan", headers=auth()).status_code == 200
    assert client.delete("/api/capture-plan", headers=auth()).status_code == 404
