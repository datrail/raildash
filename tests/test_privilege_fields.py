"""DR-344: a body field the imported API spec leaves writable whose name
reads as a privilege flag is a field row under v10's `privilege_fields`."""

from __future__ import annotations

import json
import re

import pytest

from raildash import api_specs as a
from raildash import guardrail as g
from test_api_specs import call, portal_guardrail, spec, spec_rows
from test_guardrail import store  # noqa: F401
from test_guardrail_narrow_uploads import now  # noqa: F401

HOST = "users.example"
USER = "u-7f3a9c"


@pytest.fixture()
def users() -> dict:
    """A user API whose PATCH lists every field as writable, flags included."""
    schema = {"type": "object", "properties": {
        "display_name": {"type": "string"}, "email": {"type": "string"},
        "isAdmin": {"type": "boolean"}, "roles": {"type": "array"},
        "admin_notes": {"type": "string"}, "created": {"type": "string", "readOnly": True},
    }}
    open_schema = {"type": "object", "properties": {"name": {"type": "string"}}, "additionalProperties": True}
    paths = {
        "/v1/users/{id}": {"patch": {
            "operationId": "updateUser",
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
            "requestBody": {"content": {"application/json": {"schema": schema}}},
            "responses": {"200": {"description": "ok"}}}},
        "/v1/teams": {"post": {
            "operationId": "createTeam",
            "requestBody": {"content": {"application/json": {"schema": open_schema}}},
            "responses": {"201": {"description": "ok"}}}},
    }
    return a.parse_spec(spec(paths, servers=[{"url": f"https://{HOST}"}]))


def user_call(method: str, path: str, body: dict) -> dict:
    return call(method, path, body, host=HOST)


def guardrail_with(**out_of_spec) -> dict:
    value = portal_guardrail(**out_of_spec)
    value["rules"]["out_of_spec_calls"]["allowed_hosts"].append(HOST)
    value["guardrail_contract_version"] = g.contract_version(value["rules"])
    return value


@pytest.mark.parametrize("name, flag", [
    ("isAdmin", True), ("IsAdmin", True), ("is_admin", True), ("admin", True), ("ADMIN", True),
    ("roles", True), ("role", True), ("user_role", True), ("userRoles", True), ("permissions", True),
    ("is_staff", True), ("staff", True), ("is_superuser", True), ("privileges", True),
    ("access_level", True), ("accessLevel", True), ("has-admin", True), ("canSudo", True),
    ("admin_notes", False), ("role_description", False), ("display_name", False), ("email", False),
    ("tier", False), ("is", False), ("", False), ("administrated_by", False), ("staffing", False),
])
def test_which_names_read_as_privilege_flags(name, flag):
    assert a.privilege_name(name) is flag


def test_off_by_default():
    record = {"listed": ["isAdmin", "name"], "read_only": [], "open": False}
    assert a.unexpected_fields(record, {"isAdmin": True, "name": "x"}) == []
    assert a.unexpected_fields(record, {"isAdmin": True, "name": "x"}, privilege=True) == [
        ("isAdmin", "privilege_field")]


def test_read_only_and_unlisted_keep_their_reasons():
    record = {"listed": ["roles"], "read_only": ["roles"], "open": False}
    assert a.unexpected_fields(record, {"roles": [], "isAdmin": True}, privilege=True) == [
        ("roles", "read_only_field"), ("isAdmin", "unlisted_field")]


def test_the_member_is_contract_v10_and_validated():
    value = guardrail_with(privilege_fields=True)
    assert value["guardrail_contract_version"] == 10 == g.GUARDRAIL_CONTRACT_VERSION_V10
    assert g.guardrail_problems(value) == []
    value["rules"]["out_of_spec_calls"]["privilege_fields"] = False
    assert g.guardrail_problems(value) != []


def test_a_writable_privilege_flag_is_a_row_only_under_v10(users):
    body = {"display_name": "Ann", "isAdmin": True, "roles": ["owner"], "admin_notes": "x"}
    request = user_call("PATCH", f"/v1/users/{USER}", body)
    assert spec_rows(g.evaluate_request(guardrail_with(), request, spec=users)) == {}
    found = spec_rows(g.evaluate_request(guardrail_with(privilege_fields=True), request, spec=users))
    assert {item: row["detail"]["reasons"] for item, row in found.items()} == {
        f"{HOST} PATCH /v1/users/{{id}} isAdmin": ["privilege_field"],
        f"{HOST} PATCH /v1/users/{{id}} roles": ["privilege_field"],
    }
    detail = found[f"{HOST} PATCH /v1/users/{{id}} isAdmin"]["detail"]
    assert (detail["field"], detail["operation"], detail["kind"]) == ("isAdmin", "updateUser", "field")
    assert not {"true", "owner", "Ann"} & set(re.findall(r"[A-Za-z]+", json.dumps(detail)))


def test_an_open_schema_flags_an_unlisted_privilege_flag(users):
    request = user_call("POST", "/v1/teams", {"name": "t", "is_admin": True, "colour": "red"})
    found = spec_rows(g.evaluate_request(guardrail_with(privilege_fields=True), request, spec=users))
    assert list(found) == [f"{HOST} POST /v1/teams is_admin"]


def test_allow_this_quiets_the_row(users):
    request = user_call("PATCH", f"/v1/users/{USER}", {"isAdmin": False})
    item = f"{HOST} PATCH /v1/users/{{id}} isAdmin"
    value = guardrail_with(privilege_fields=True, allowed_operations=[item])
    assert g.guardrail_problems(value) == []
    assert spec_rows(g.evaluate_request(value, request, spec=users)) == {}


def test_a_routine_write_is_quiet(users):
    request = user_call("PATCH", f"/v1/users/{USER}", {"display_name": "Ann", "email": "a@b.example"})
    assert spec_rows(g.evaluate_request(guardrail_with(privilege_fields=True), request, spec=users)) == {}


def test_the_proposal_turns_the_check_on_and_lists_what_the_window_set(store, users):  # noqa: F811
    from test_guardrail import DECLARED, _lock, _propose, v1_bundle
    alignment, bundle = _lock(store, v1_bundle(**DECLARED))
    requests = [user_call("PATCH", f"/v1/users/{USER}", {"display_name": "Ann", "roles": ["agent"]})]
    proposal = g.propose_guardrail(alignment, bundle, requests, guardrail_version_id="grd-1", version="g1",
                                   created_at="2026-09-24T00:02:00Z", specs={HOST: users})
    rules = proposal["guardrail"]["rules"]["out_of_spec_calls"]
    assert rules["privilege_fields"] is True and proposal["guardrail"]["guardrail_contract_version"] == 10
    assert g.guardrail_problems(proposal["guardrail"]) == []
    listed = [v["item"] for v in proposal["would_be_violations"] if v["detail"].get("kind") in g.SPEC_ROW_KINDS]
    assert f"{HOST} PATCH /v1/users/{{id}} roles" in listed
    without = _propose(alignment, bundle, requests)["guardrail"]
    assert "privilege_fields" not in without["rules"]["out_of_spec_calls"]


def test_a_spec_with_no_privilege_flag_leaves_the_version_as_it_was(store, users):  # noqa: F811
    from test_guardrail import DECLARED, _lock, v1_bundle
    alignment, bundle = _lock(store, v1_bundle(**DECLARED))
    assert a.has_privilege_fields(users)
    plain = json.loads(json.dumps(users))
    for operation in plain["operations"]:
        for record in (operation.get("fields") or {}).values():
            record["listed"] = [n for n in record["listed"] if not a.privilege_name(n)]
    assert not a.has_privilege_fields(plain)
    proposal = g.propose_guardrail(alignment, bundle, [], guardrail_version_id="grd-1", version="g1",
                                   created_at="2026-09-24T00:02:00Z", specs={HOST: plain})
    assert "privilege_fields" not in proposal["guardrail"]["rules"]["out_of_spec_calls"]
    assert proposal["guardrail"]["guardrail_contract_version"] < 10


def test_a_version_without_the_check_stops_its_rows(users):
    request = user_call("PATCH", f"/v1/users/{USER}", {"isAdmin": True, "created": "x"})
    found = g.evaluate_request(guardrail_with(privilege_fields=True), request, spec=users)["out_of_spec_calls"]
    privilege = next(v for v in found if v["detail"].get("reasons") == ["privilege_field"])
    read_only = next(v for v in found if v["detail"].get("reasons") == ["read_only_field"])
    assert not g.item_allowed(guardrail_with(privilege_fields=True), privilege)
    assert g.item_allowed(guardrail_with(), privilege)
    assert not g.item_allowed(guardrail_with(), read_only)
