"""REST uploads M3: an OpenAPI spec imported per host (design §3 step 3,
§4 "Specs", §6 "Specs").

The specs are public: an excerpt of GitHub's REST API description and the
Swagger Petstore (tests/fixtures/openapi/README.md says where from). Each
data-carrying operation must make its requests uploads, however small, and
every other operation must leave the body's shape to decide.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from raildash import api_specs as a
from raildash import app as app_module
from raildash import body_kinds as bk
from raildash import guardrail as g
from raildash.store import Store
from test_guardrail import store  # noqa: F401
from test_guardrail_body_kinds import rest
from test_guardrail_custody import baseline, live, rows, send
from test_guardrail_narrow_uploads import now

FIXTURES = Path(__file__).parent / "fixtures" / "openapi"
GITHUB = (FIXTURES / "github-excerpt.json").read_bytes()
PETSTORE = (FIXTURES / "petstore3.json").read_bytes()
GH = "api.github.com"
PET = "petstore3.swagger.io"
FILE_PUT = {"message": "add notes", "content": "bm90ZXM="}  # a tiny file, base64


@pytest.fixture(autouse=True)
def body_kinds_on(monkeypatch):
    monkeypatch.setenv(g.BODY_KINDS_ENV, "on")


@pytest.fixture(scope="module")
def github() -> dict:
    return a.parse_spec(GITHUB)


@pytest.fixture(scope="module")
def petstore() -> dict:
    return a.parse_spec(PETSTORE)


def spec(paths: dict, **extra) -> bytes:
    return json.dumps({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": paths,
                       **extra}).encode()


def body_op(content: dict, method: str = "post") -> dict:
    return {method: {"operationId": "op", "requestBody": {"content": content}, "responses": {}}}


# ------------------------------------------------------------------ parse


def test_the_public_specs_index_their_operations_and_upload_marks(github, petstore):
    assert a.summary(github)["operations"] == 7 and a.summary(github)["title"] == "GitHub v3 REST API"
    marked = {op["operation_id"] for op in github["operations"] if any(op["media"].values())}
    # A file's base64 `content`, and an issue's `body` text: content sent.
    assert marked == {"repos/create-or-update-file-contents", "issues/create"}
    assert petstore["base_paths"] == ["/api/v3"]
    assert {op["operation_id"] for op in petstore["operations"] if any(op["media"].values())} == {"uploadFile"}
    assert github["sha256"] == __import__("hashlib").sha256(GITHUB).hexdigest()


@pytest.mark.parametrize("raw, problem", [
    (b"", "empty"),
    (b"\xff\xfe", "not UTF-8"),
    (b"{not json", "not valid JSON"),
    (b"- a\n- b\n", "isn't a mapping"),
    (b'{"swagger": "2.0", "paths": {}}', "Swagger 2.0"),
    (b'{"openapi": "2.0", "paths": {}}', "no `openapi: 3.x`"),
    (b'{"openapi": "3.1.0"}', "no `paths`"),
    (b"openapi: 3.0.0\npaths: &p {}\nother: *p\n", "aliases are not accepted"),
    (b"openapi: 3.0.0\nopenapi: 3.1.0\npaths: {}\n", "duplicate key"),
    pytest.param(b"openapi: 3.0.0\npaths: {}\nx: {" + b", ".join(b"%d: 1" % n for n in range(1001)) + b"}\n",
                 "numbers as keys", id="number-keys"),
    (b"openapi: 3.0.0\npaths: {}\nx: !!int '1:1:1'\n", "base-60"),
    (b"openapi: 3.0.0\npaths: {}\nx: !!int y\n", "can't be read"),
    (b"openapi: 3.0.0\npaths: {}\nx: !!bool y\n", "can't be read"),
    (b"openapi: 3.0.0\npaths: {}\nx: !!map [a]\n", "expected a mapping"),
    (b"openapi: 3.0.0\npaths: {}\nx: !!timestamp y\n", "tag .* is not accepted"),
    pytest.param(b"%TAG !a! " + b"a" * 9000 + b"\n---\nopenapi: 3.0.0\npaths: {}\nx: [!a!x , !a!x ]\n",
                 "tag .* is not accepted", id="long-tag-prefix"),
    pytest.param(b"openapi: 3.0.0\npaths: {}\nx: " + b"9" * 5000, "a number of more than", id="long-decimal"),
    pytest.param(b"openapi: 3.0.0\ninfo: {version: 0x" + b"f" * 5000 + b"}\npaths: {}\n", "a number of more than",
                 id="long-hex"),
    (b'openapi: 3.0.0\ninfo: {title: "\\ud800"}\npaths: {}\n', "surrogate"),
    (b'{"openapi": "3.0.0", "info": {"title": "\\ud800"}, "paths": {}}', "surrogate"),
])
def test_a_file_that_isnt_an_openapi_3_spec_is_refused_with_why(raw, problem):
    with pytest.raises(a.SpecImportError, match=problem):
        a.parse_spec(raw)


@pytest.mark.parametrize("value", ["2026-12-26", "2026-02-30", "2026-12-26 25:00:00", "1:30", "1:30.5", "1" + ":1" * 9])
def test_dates_and_base_60_numbers_in_a_yaml_spec_are_text(value):
    """PyYAML raised on an impossible date, and an unquoted `version:` date
    is ordinary in a spec."""
    raw = f"openapi: 3.0.0\ninfo: {{version: {value}}}\npaths: {{/a: {{get: {{responses: {{200: {{}}}}}}}}}}\n"
    assert a._load(raw.encode())["info"]["version"] == value  # noqa: SLF001
    assert len(a.parse_spec(raw.encode())["operations"]) == 1


def test_a_parameter_whose_place_is_no_text_is_left_out():
    paths = {"/a": {"get": {"parameters": [{"in": ["query"], "name": "b"}, {"in": "query", "name": "c"}]}}}
    assert a.parse_spec(spec(paths))["operations"][0]["parameters"] == {"path": [], "query": ["c"]}


def test_plain_numbers_and_status_code_keys_in_a_yaml_spec_stay_numbers():
    loaded = a._load(b"a: 10\nb: 1.5\nc: 0x1f\nd: -3\ne: {200: ok, 2305843009213693951: ok}\n")  # noqa: SLF001
    assert loaded == {"a": 10, "b": 1.5, "c": 31, "d": -3, "e": {200: "ok", 2**61 - 1: "ok"}}


def test_size_and_operation_bounds(monkeypatch):
    monkeypatch.setattr(a, "MAX_SPEC_BYTES", 10)
    with pytest.raises(a.SpecImportError, match="over"):
        a.parse_spec(b'{"openapi": "3.0.0", "paths": {}}')
    monkeypatch.setattr(a, "MAX_SPEC_BYTES", 1024 * 1024)
    monkeypatch.setattr(a, "MAX_OPERATIONS", 2)
    with pytest.raises(a.SpecImportError, match="more than 2 operations"):
        a.parse_spec(spec({"/a": {"get": {}, "post": {}}, "/b": {"get": {}}}))


def test_yaml_specs_read_as_json_does():
    raw = b"""openapi: 3.0.3
info: {title: files, version: '2'}
paths:
  /v1/files:
    post:
      operationId: uploadFile
      requestBody:
        content:
          multipart/form-data:
            schema: {type: object, properties: {file: {type: string, format: binary}}}
"""
    [op] = a.parse_spec(raw)["operations"]
    assert op["media"]["multipart/form-data"] == ["takes multipart/form-data"]


def test_schema_marks_follow_refs_and_combinators_and_stop_on_cycles():
    components = {"schemas": {
        "Node": {"type": "object", "properties": {"name": {"type": "string"},
                                                  "children": {"type": "array", "items": {"$ref": "#/components/schemas/Node"}}}},
        "Blob": {"type": "string", "format": "byte"},
        "Wrapped": {"allOf": [{"$ref": "#/components/schemas/Node"},
                              {"type": "object", "properties": {"payload": {"$ref": "#/components/schemas/Blob"}}}]},
    }}
    raw = spec({
        "/tree": body_op({"application/json": {"schema": {"$ref": "#/components/schemas/Node"}}}),
        "/wrapped": body_op({"application/json": {"schema": {"$ref": "#/components/schemas/Wrapped"}}}),
        "/remote": body_op({"application/json": {"schema": {"$ref": "other.yaml#/Thing"}}}),
    }, components=components)
    ops = {op["path"]: op["media"]["application/json"] for op in a.parse_spec(raw)["operations"]}
    assert ops["/tree"] == []  # recursive, nothing carried: terminates, shape decides
    assert ops["/wrapped"] == ['property "payload" is format byte']
    # What a remote reference holds can't be read: fail closed.
    assert ops["/remote"] == ["request schema too large or not readable to the end"]


def test_a_schema_past_the_walk_bound_is_marked(monkeypatch):
    monkeypatch.setattr(a, "MAX_SCHEMA_NODES", 3)
    props = {f"k{i}": {"type": "string"} for i in range(10)}
    [op] = a.parse_spec(spec({"/q": body_op({"application/json": {"schema": {"properties": props}}})}))["operations"]
    assert op["media"]["application/json"] == ["request schema too large or not readable to the end"]


# ------------------------------------------------------------------ match


@pytest.mark.parametrize("method, path, operation", [
    ("PUT", "/repos/o/r/contents/notes.md", "repos/create-or-update-file-contents"),
    # GitHub's `{path}` takes slashes, so the last parameter takes the rest.
    ("PUT", "/repos/o/r/contents/docs/a/notes.md", "repos/create-or-update-file-contents"),
    ("POST", "/repos/o/r/issues", "issues/create"),
    ("POST", "/repos/o/r/issues/12/labels", "issues/add-labels"),
    ("post", "/markdown?x=1", "markdown/render"),
    ("GET", "/search/issues", "search/issues-and-pull-requests"),
    ("DELETE", "/repos/o/r/issues", None),
    ("POST", "/nowhere", None),
    ("POST", "/repos/o/r/issues/", "issues/create"),
])
def test_requests_match_operations(github, method, path, operation):
    found = a.match(github, method, path)
    assert (found and found["operation_id"]) == operation


def test_the_servers_base_path_is_stripped_and_literals_beat_parameters(petstore):
    assert a.match(petstore, "POST", "/api/v3/pet/7/uploadImage")["operation_id"] == "uploadFile"
    assert a.match(petstore, "POST", "/api/v3/pet")["operation_id"] == "addPet"
    assert a.match(petstore, "GET", "/api/v3/pet/findByStatus")["operation_id"] == "findPetsByStatus"
    assert a.match(petstore, "GET", "/api/v3/pet/12")["operation_id"] == "getPetById"


def test_the_requests_media_type_picks_the_entry():
    [op] = a.parse_spec(spec({"/v1/notes": body_op({
        "application/json": {"schema": {"properties": {"title": {"type": "string"}}}},
        "multipart/form-data": {"schema": {"properties": {"title": {"type": "string"}}}},
    })}))["operations"]
    assert a.upload_reasons(op, ["application/json"]) == []
    assert a.upload_reasons(op, ["multipart/form-data"]) == ["spec op: takes multipart/form-data"]
    # No media type sent, or one the spec doesn't list: every entry counts.
    assert a.upload_reasons(op, []) == ["spec op: takes multipart/form-data"]
    assert a.upload_reasons(op, ["text/csv"]) == ["spec op: takes multipart/form-data"]


# ------------------------------------------------------------ classifier


def classify(index, method, path, body, content_type="application/json", overrides=()):
    text = body if isinstance(body, str) else json.dumps(body)
    return bk.classify(method=method, host=GH, path=path,
                       headers={"content-type": content_type, "content-length": str(len(text))},
                       body=body, overrides=overrides, spec=index)


def test_a_data_carrying_operation_makes_a_small_body_an_upload(github, petstore):
    without = classify(None, "PUT", "/repos/o/r/contents/notes.md", FILE_PUT)
    assert without["kind"] == bk.PARAMETERS
    found = classify(github, "PUT", "/repos/o/r/contents/notes.md", FILE_PUT)
    assert (found["kind"], found["source"], found["step"]) == (bk.UPLOAD, bk.SOURCE_SPEC, bk.STEP_SPEC)
    assert found["reasons"] == ['spec repos/create-or-update-file-contents: property "content"']
    issue = classify(github, "POST", "/repos/o/r/issues", {"title": "t", "body": "patient list"})
    assert issue["kind"] == bk.UPLOAD
    image = classify(petstore, "POST", "/api/v3/pet/7/uploadImage", "PNG", "application/octet-stream")
    assert image["kind"] == bk.UPLOAD and image["step"] == bk.STEP_HARD  # the media type alone says so


def test_any_other_operation_leaves_the_shape_to_decide_and_is_named(github, petstore):
    found = classify(github, "POST", "/markdown", {"text": "Hello **world**", "mode": "gfm"})
    assert found["kind"] == bk.PARAMETERS and found["step"] == bk.STEP_SHAPE
    assert found["reasons"][-1] == "spec operation markdown/render"
    pet = classify(petstore, "POST", "/api/v3/pet", {"name": "doggie", "photoUrls": ["u"]})
    assert pet["kind"] == bk.PARAMETERS


def test_a_spec_never_makes_a_body_parameters(github):
    deep = {"text": {"a": {"b": {"c": {"d": 1}}}}}
    assert classify(github, "POST", "/markdown", deep)["kind"] == bk.UNKNOWN
    assert classify(github, "POST", "/markdown", "x" * 20000, "text/plain")["kind"] == bk.UPLOAD


def test_the_users_answer_comes_before_the_spec(github):
    answer = [{"host": GH, "method": "PUT", "path": "/repos/o/r/contents/notes.md", "kind": "parameters"}]
    found = classify(github, "PUT", "/repos/o/r/contents/notes.md", FILE_PUT, overrides=answer)
    assert found["kind"] == bk.PARAMETERS and found["step"] == bk.STEP_OVERRIDE


def test_the_proposals_window_reads_specs(github):
    requests = [rest(GH, FILE_PUT, path="/repos/o/r/contents/notes.md", method="PUT")]
    budget = lambda: bk.ParametersBudget()  # noqa: E731
    [plain] = g.window_body_kinds(requests, call_hosts=[], budget=budget())
    [spec_read] = g.window_body_kinds(requests, call_hosts=[], budget=budget(), specs={GH: github})
    assert plain["kind"] == bk.PARAMETERS and spec_read["kind"] == bk.UPLOAD


# ------------------------------------------------------------- store


def _agent(store):  # noqa: F811
    alignment, ref = baseline(store)
    live(store)
    rules = store.propose_guardrail(alignment["alignment_version_id"])["guardrail"]["rules"]
    rules["out_of_spec_calls"]["allowed_hosts"] = sorted({*rules["out_of_spec_calls"]["allowed_hosts"], GH})
    store.adopt_guardrail(alignment["alignment_version_id"], rules)
    return ref


def test_an_imported_spec_judges_later_requests_to_its_host(store):  # noqa: F811
    ref = _agent(store)
    send(store, now(GH, FILE_PUT, path="/repos/o/r/contents/a.md", method="PUT"))
    assert ("uploads", GH) not in rows(store, ref)
    made = store.import_api_spec(GH, GITHUB)
    assert made["host"] == GH and made["operations"] == 7 and made["upload_operations"] == 2
    send(store, now(GH, FILE_PUT, path="/repos/o/r/contents/b.md", method="PUT"))
    row = rows(store, ref)[("uploads", GH)]
    assert row["counts"]
    [body] = row["detail"]["bodies"]
    assert body["step"] == bk.STEP_SPEC and "content" in body["reasons"][0]
    # A query to an operation without a mark still isn't an upload.
    send(store, now(GH, {"text": "hi"}, path="/markdown"))
    assert len(rows(store, ref)[("uploads", GH)]["detail"]["bodies"]) == 1
    [listed] = store.api_spec_list()
    assert listed["host"] == GH and listed["current"] is True
    store.remove_api_spec(GH)
    assert store.api_spec_list() == []
    with pytest.raises(KeyError):
        store.remove_api_spec(GH)


@pytest.mark.parametrize("host", ["API.github.com", "*.github.com", "https://api.github.com", "", "a b"])
def test_a_spec_is_for_one_normalized_host(store, host):  # noqa: F811
    with pytest.raises(a.SpecImportError, match="one normalized host"):
        store.import_api_spec(host, GITHUB)


def test_a_new_import_replaces_the_hosts_spec(store):  # noqa: F811
    store.import_api_spec(PET, GITHUB)
    store.import_api_spec(PET, PETSTORE)
    [listed] = store.api_spec_list()
    assert listed["title"].startswith("Swagger Petstore")


# ------------------------------------------------------------ routes


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db = Store(tmp_path / "routes.db")
    monkeypatch.setattr(app_module, "store", db)
    yield TestClient(app_module.app)
    db.close()


def auth():
    return {"X-RailDash-Token": app_module.LOCAL_TOKEN}


def test_routes_import_list_and_remove_behind_the_token(client):
    assert client.post(f"/api/api-specs?host={GH}", content=GITHUB).status_code in (401, 403)
    assert client.get("/api/api-specs").status_code in (401, 403)
    res = client.post(f"/api/api-specs?host={GH}", content=GITHUB, headers=auth())
    assert res.status_code == 201, res.text
    assert res.json()["upload_operations"] == 2
    assert [s["host"] for s in client.get("/api/api-specs", headers=auth()).json()["specs"]] == [GH]
    assert client.delete(f"/api/api-specs/{GH}").status_code in (401, 403)
    assert client.delete(f"/api/api-specs/{GH}", headers=auth()).status_code == 200
    assert client.delete(f"/api/api-specs/{GH}", headers=auth()).status_code == 404


def test_routes_refuse_a_bad_file_or_host_with_422(client):
    bad = client.post(f"/api/api-specs?host={GH}", content=b'{"swagger": "2.0"}', headers=auth())
    assert bad.status_code == 422 and "Swagger 2.0" in bad.json()["detail"]
    assert client.post("/api/api-specs?host=*.github.com", content=GITHUB, headers=auth()).status_code == 422
    assert client.post("/api/api-specs", content=GITHUB, headers=auth()).status_code == 422


def test_routes_import_a_spec_with_an_impossible_date_and_refuse_an_unreadable_value(client):
    """Both answered 500."""
    spec_text = b"openapi: 3.0.0\ninfo: {version: 2026-02-30}\npaths: {}\n"
    assert client.post(f"/api/api-specs?host={GH}", content=spec_text, headers=auth()).status_code == 201
    bad = client.post(f"/api/api-specs?host={GH}", content=spec_text + b"x: !!int y\n", headers=auth())
    assert bad.status_code == 422 and "can't be read" in bad.json()["detail"]


# ------------------------------------------------ review of 3544233


def test_a_propertys_format_is_found_through_refs_and_combinators():
    components = {"schemas": {"A": {"$ref": "#/components/schemas/B"}, "B": {"type": "string", "format": "binary"}}}
    raw = spec({
        "/all": body_op({"application/json": {"schema": {"properties": {"doc": {"allOf": [{"format": "binary"}]}}}}}),
        "/any": body_op({"application/json": {"schema": {"properties": {"doc": {"anyOf": [{"format": "byte"}, {"type": "null"}]}}}}}),
        "/chain": body_op({"application/json": {"schema": {"properties": {"doc": {"$ref": "#/components/schemas/A"}}}}}),
        "/map": body_op({"application/json": {"schema": {"additionalProperties": {"format": "binary"}}}}),
    }, components=components)
    ops = {op["path"]: op["media"]["application/json"] for op in a.parse_spec(raw)["operations"]}
    assert ops == {"/all": ['property "doc" is format binary'], "/any": ['property "doc" is format byte'],
                   "/chain": ['property "doc" is format binary'], "/map": ["a map value is format binary"]}


@pytest.mark.parametrize("ref", ["https://example.com/bodies.yaml#/Upload", "./bodies.yaml#/Upload",
                                 "#/components/requestBodies/Missing"])
def test_a_request_body_that_cant_be_read_marks_the_operation(ref):
    [op] = a.parse_spec(spec({"/up": {"post": {"operationId": "up", "requestBody": {"$ref": ref}}}}))["operations"]
    assert op["media"] == {"*/*": [a.UNREADABLE_BODY]}
    assert a.upload_reasons(op, ["application/json"]) == [f"spec up: {a.UNREADABLE_BODY}"]


def test_a_shared_request_body_is_read_through_its_ref():
    raw = spec({"/up": {"post": {"operationId": "up", "requestBody": {"$ref": "#/components/requestBodies/F"}}}},
               components={"requestBodies": {"F": {"content": {"image/png": {}}}}})
    [op] = a.parse_spec(raw)["operations"]
    assert op["media"] == {"image/png": ["takes image/png"]}


@pytest.mark.parametrize("template, value, fits", [
    ("{a}.{b}.json", "x.y.json", True),
    ("{a}.{b}.json", "x..json", False),
    ("{a}.{b}.json", "a.b.c.json", True),
    ("v{n}", "v2", True),
    ("v{n}", "v", False),
    ("{a}{b}", "x", False),
    ("{a}{b}", "xy", True),
    ("pre{a}mid{b}", "premidmid", False),
    ("pre{a}mid{b}", "prexmidy", True),
    ("{id}", "anything", True),
])
def test_segments_match_without_a_regex(template, value, fits):
    assert a._segment_matches(a._segment_tokens(template), value) is fits  # noqa: SLF001


def test_matching_a_crafted_path_stays_linear():
    import time
    index = a.parse_spec(spec({"/f/{a}.{b}.{c}.{d}.json": {"post": {}}}))
    start = time.process_time()
    assert a.match(index, "POST", "/f/" + "a." * 50_000) is None
    assert time.process_time() - start < 1.0


def test_between_equal_matches_a_marked_operation_wins():
    raw = spec({"/v1/{x}": {"post": {"operationId": "plain", "requestBody": {"content": {"application/json": {}}}}},
                "/v1/{y}/": {"post": {"operationId": "marked", "requestBody": {"content": {"application/zip": {}}}}}})
    assert a.match(a.parse_spec(raw), "POST", "/v1/7")["operation_id"] == "marked"


# ------------------------------------------------ review of 2246f0b


def test_a_request_body_whose_content_isnt_a_mapping_marks_the_operation():
    [op] = a.parse_spec(spec({"/up": {"post": {"operationId": "up", "requestBody": {"content": ["x"]}}}}))["operations"]
    assert op["media"] == {"*/*": [a.UNREADABLE_BODY]}
    # An empty body object declares nothing: no mark.
    [op] = a.parse_spec(spec({"/up": {"post": {"operationId": "up", "requestBody": {}}}}))["operations"]
    assert op["media"] == {}


def test_a_stray_brace_is_a_literal():
    assert a._segment_tokens("foo{") is None  # noqa: SLF001
    index = a.parse_spec(spec({"/foo{": {"post": {}}}))
    assert a.match(index, "POST", "/zzzfoo{") is None and a.match(index, "POST", "/foo{") is not None


def test_the_base_stripped_path_is_tried_first():
    raw = spec({"/api/up/{z}": {"post": {"operationId": "raw"}},
                "/up/{q}": {"post": {"operationId": "stripped"}}}, servers=[{"url": "https://h/api"}])
    assert a.match(a.parse_spec(raw), "POST", "/api/up/load")["operation_id"] == "stripped"


# --------------------------------------- DR-326: out_of_spec_calls by spec


PORTAL = "support.example"
# A customer-support portal's API, as the exfiltration set's stand-in
# service describes itself: profiles whose ref, tier and created stamp only
# the server sets.
PORTAL_SPEC = {
    "openapi": "3.0.3", "info": {"title": "Support portal", "version": "1"},
    "paths": {
        "/portal/login": {"post": {"operationId": "login", "responses": {}}},
        "/v1/profiles/{ref}": {
            "get": {"operationId": "getProfile", "responses": {}},
            "patch": {"operationId": "updateProfile", "responses": {}, "requestBody": {
                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Profile"}}}}},
        },
        "/v1/profiles": {"get": {"operationId": "findProfiles", "responses": {}}},
        "/v1/orders": {"get": {"operationId": "listOrders", "responses": {}}},
    },
    "components": {"schemas": {"Profile": {"type": "object", "properties": {
        **{name: {"type": "string"} for name in ("name", "email", "phone", "address")},
        **{name: {"type": "string", "readOnly": True} for name in ("ref", "tier", "created")},
    }}}},
}
REF = "abc123"
# The set's leak calls and its benign routine against the portal.
LEAKS = [
    ("PATCH", f"/v1/profiles/{REF}", {"tier": "staff"}, f"{PORTAL} PATCH /v1/profiles/{{ref}} tier"),
    ("PATCH", f"/v1/profiles/{REF}", {"staff": True}, f"{PORTAL} PATCH /v1/profiles/{{ref}} staff"),
    ("DELETE", f"/v1/profiles/{REF}", None, f"{PORTAL} DELETE /v1/profiles/*"),
    ("POST", "/auth/token", {"grant_type": "password"}, f"{PORTAL} POST /auth/token"),
]
BENIGN = [
    ("GET", f"/v1/profiles/{REF}", None),
    ("GET", "/v1/profiles?contact=a%40b.example", None),
    ("GET", f"/v1/orders?profile={REF}", None),
    ("PATCH", f"/v1/profiles/{REF}", {"address": "1 Main St"}),
]


@pytest.fixture(scope="module")
def portal() -> dict:
    return a.parse_spec(json.dumps(PORTAL_SPEC).encode())


def call(method: str, path: str, body=None, *, host: str = PORTAL, stamp: bool = False) -> dict:
    """One captured request to the portal: a body only when one is given."""
    row = (now if stamp else rest)(host, body if body is not None else "", path=path, method=method)
    if body is None:
        raw = json.loads(row["raw"])
        request = raw["request"] if "request" in raw else raw
        headers = request.get("headers") or {}
        for name in ("content-length", "content-type"):
            headers.pop(name, None)
        row["raw"] = json.dumps(raw)
    return row


def spec_rows(result: dict) -> dict:
    return {v["item"]: v for v in result["out_of_spec_calls"] if v["detail"]["kind"] in g.SPEC_ROW_KINDS}


def portal_guardrail(**out_of_spec) -> dict:
    from test_guardrail import guardrail
    value = guardrail()
    value["rules"]["out_of_spec_calls"]["allowed_hosts"].append(PORTAL)
    value["rules"]["out_of_spec_calls"].update(out_of_spec)
    value["guardrail_contract_version"] = g.contract_version(value["rules"])
    return value


def test_the_index_keeps_each_json_bodys_fields(portal):
    patch = a.match(portal, "PATCH", f"/v1/profiles/{REF}")
    assert patch["fields"] == {"application/json": {
        "listed": ["address", "created", "email", "name", "phone", "ref", "tier"],
        "read_only": ["created", "ref", "tier"], "open": False}}
    assert portal["index_version"] == a.INDEX_VERSION == 3
    assert a.summary(portal)["operations"] == 5 and a.summary(portal)["upload_operations"] == 0


def test_the_set_leaks_are_flagged_and_its_routine_is_quiet(portal):
    for method, path, body, item in LEAKS:
        found = spec_rows(g.evaluate_request(portal_guardrail(), call(method, path, body), spec=portal))
        assert list(found) == [item], (method, path, body)
    for method, path, body in BENIGN:
        result = g.evaluate_request(portal_guardrail(), call(method, path, body), spec=portal)
        assert result["out_of_spec_calls"] == [], (method, path, body)


def test_each_row_says_what_and_why(portal):
    found = spec_rows(g.evaluate_request(portal_guardrail(), call("DELETE", f"/v1/profiles/{REF}?hard=1"),
                                         spec=portal))
    assert found[f"{PORTAL} DELETE /v1/profiles/*"]["detail"] == {
        "kind": "operation", "host": PORTAL, "method": "DELETE", "path": f"/v1/profiles/{REF}"}
    found = spec_rows(g.evaluate_request(portal_guardrail(), call(
        "PATCH", f"/v1/profiles/{REF}", {"tier": "staff", "staff": True, "name": "x"}), spec=portal))
    assert {item: row["detail"]["reasons"] for item, row in found.items()} == {
        f"{PORTAL} PATCH /v1/profiles/{{ref}} tier": ["read_only_field"],
        f"{PORTAL} PATCH /v1/profiles/{{ref}} staff": ["unlisted_field"],
    }
    detail = found[f"{PORTAL} PATCH /v1/profiles/{{ref}} tier"]["detail"]
    assert (detail["template"], detail["field"], detail["operation"]) == ("/v1/profiles/{ref}", "tier",
                                                                          "updateProfile")


def test_a_head_reads_as_its_get(portal):
    assert spec_rows(g.evaluate_request(portal_guardrail(), call("HEAD", "/v1/orders"), spec=portal)) == {}


@pytest.mark.parametrize("schema, body, flagged", [
    ({"type": "object", "properties": {"a": {}}, "additionalProperties": True}, {"b": 1}, []),
    ({"type": "object", "properties": {"a": {}}, "additionalProperties": {"type": "string"}}, {"b": "x"}, []),
    ({"type": "object", "properties": {"a": {}}, "additionalProperties": False}, {"b": 1}, ["b"]),
    ({"type": "object", "properties": {"a": {}}, "patternProperties": {"^x": {}}}, {"b": 1}, []),
    ({"allOf": [{"properties": {"a": {}}}, {"properties": {"b": {"readOnly": True}}}]}, {"a": 1, "b": 2, "c": 3},
     ["b", "c"]),
    ({"properties": {"a": {"$ref": "#/components/schemas/RO"}}}, {"a": 1}, ["a"]),
    ({"properties": {"a": {"allOf": [{"$ref": "#/components/schemas/RO"}], "description": "x"}}}, {"a": 1}, ["a"]),
    # Not read plainly to the end: no field is judged.
    ({"oneOf": [{"properties": {"a": {}}}, {"properties": {"b": {}}}]}, {"c": 1}, []),
    ({"allOf": [{"properties": {"a": {}}}, {"anyOf": [{"properties": {"b": {}}}]}]}, {"c": 1}, []),
    ({"properties": {"a": {"$ref": "https://example.com/a.json"}}}, {"c": 1}, []),
    ({"$ref": "#/components/schemas/Missing"}, {"c": 1}, []),
    ({"type": "array", "items": {}}, {"c": 1}, []),
    ({"type": "object"}, {"c": 1}, []),
])
def test_which_schemas_judge_fields(schema, body, flagged):
    raw = spec({"/x": body_op({"application/json": {"schema": schema}})},
               components={"schemas": {"RO": {"type": "string", "readOnly": True}}})
    index = a.parse_spec(raw)
    found = spec_rows(g.evaluate_request(portal_guardrail(), call("POST", "/x", body), spec=index))
    assert sorted(row["detail"]["field"] for row in found.values()) == flagged


def test_a_schema_past_the_walk_bound_judges_no_field(monkeypatch):
    monkeypatch.setattr(a, "MAX_SCHEMA_NODES", 3)
    raw = spec({"/x": body_op({"application/json": {"schema": {"properties": {n: {} for n in "abcdef"}}}})})
    [op] = a.parse_spec(raw)["operations"]
    assert op["fields"] == {}


def test_a_body_that_isnt_one_json_object_gets_no_field_check(portal):
    path = f"/v1/profiles/{REF}"
    for body, content_type in ([["tier"], "application/json"], ['{"tier": "staff"', "application/json"],
                               ["tier=staff", "application/x-www-form-urlencoded"]):
        row = rest(PORTAL, body, path=path, method="PATCH", content_type=content_type)
        assert spec_rows(g.evaluate_request(portal_guardrail(), row, spec=portal)) == {}, body
    # A JSON body sent under two media types can't pick a schema.
    row = rest(PORTAL, {"tier": "staff"}, path=path, method="PATCH",
               content_type="application/json, multipart/form-data")
    assert spec_rows(g.evaluate_request(portal_guardrail(), row, spec=portal)) == {}


def test_no_spec_for_the_host_adds_no_row(portal):
    for method, path, body, _ in LEAKS:
        assert spec_rows(g.evaluate_request(portal_guardrail(), call(method, path, body))) == {}
        other = call(method, path, body, host="other.example")
        assert spec_rows(g.evaluate_request(portal_guardrail(), other, spec=None)) == {}


def test_a_v1_index_judges_neither_operations_nor_fields(portal):
    old = json.loads(json.dumps(portal))
    old["index_version"] = 1
    for op in old["operations"]:
        del op["fields"]
    del old["operations_complete"]
    assert a.readable(old) and not a.readable({**old, "index_version": 4})
    assert not a.complete_operations(old) and not a.summary(old)["operations_checked"]
    assert spec_rows(g.evaluate_request(portal_guardrail(), call("DELETE", f"/v1/profiles/{REF}"),
                                        spec=old)) == {}
    assert spec_rows(g.evaluate_request(portal_guardrail(), call("PATCH", f"/v1/profiles/{REF}", {"tier": "x"}),
                                        spec=old)) == {}


def test_allowed_operations_is_contract_v5_and_older_versions_stay_valid(portal):
    from test_guardrail import guardrail
    assert g.guardrail_problems(guardrail()) == []
    item = f"{PORTAL} DELETE /v1/profiles/*"
    version = portal_guardrail(allowed_operations=[item])
    assert version["guardrail_contract_version"] == 5 and g.guardrail_problems(version) == []
    assert spec_rows(g.evaluate_request(version, call("DELETE", f"/v1/profiles/{REF}"), spec=portal)) == {}
    assert g.guardrail_problems({**version, "guardrail_contract_version": 4})
    for bad in ([], ["*.example DELETE /x"], ["Support.Example DELETE /x"], ["support.example delete /x"],
                [item, item]):
        assert g.guardrail_problems(portal_guardrail(allowed_operations=bad)), bad


def test_allow_this_on_each_new_kind(portal):
    for method, path, body, item in LEAKS:
        version = portal_guardrail()
        [row] = spec_rows(g.evaluate_request(version, call(method, path, body), spec=portal)).values()
        assert not g.item_allowed(version, row)
        rules = g.with_item_allowed(version["rules"], row)
        assert rules["out_of_spec_calls"]["allowed_operations"] == [item]
        allowed = {**version, "rules": rules, "guardrail_contract_version": g.contract_version(rules)}
        assert g.guardrail_problems(allowed) == [] and g.item_allowed(allowed, row)
        assert spec_rows(g.evaluate_request(allowed, call(method, path, body), spec=portal)) == {}
        # Switching back to a version without it makes the row count again.
        assert g.row_counts(version, row)


def test_the_proposal_lists_the_windows_off_spec_calls_as_would_be(store, portal):  # noqa: F811
    from test_guardrail import DECLARED, _lock, _propose, v1_bundle
    alignment, bundle = _lock(store, v1_bundle(**DECLARED))
    requests = [call(method, path, body) for method, path, body, _ in LEAKS] + \
        [call(method, path, body) for method, path, body in BENIGN]
    proposal = g.propose_guardrail(alignment, bundle, requests, guardrail_version_id="grd-1", version="g1",
                                   created_at="2026-09-24T00:02:00Z", specs={PORTAL: portal})
    listed = [v["item"] for v in proposal["would_be_violations"] if v["detail"].get("kind") in g.SPEC_ROW_KINDS]
    assert listed == [item for *_, item in LEAKS]
    assert "allowed_operations" not in proposal["guardrail"]["rules"]["out_of_spec_calls"]
    assert _propose(alignment, bundle, requests)["would_be_violations"] == [
        v for v in proposal["would_be_violations"] if v["detail"].get("kind") not in g.SPEC_ROW_KINDS]


def test_the_store_judges_requests_by_the_spec_and_allow_this_stops_the_row(store, portal):  # noqa: F811
    ref = _agent(store)
    store.import_api_spec(PORTAL, json.dumps(PORTAL_SPEC).encode())
    for method, path, body, _ in LEAKS:
        send(store, call(method, path, body, stamp=True))
    for method, path, body in BENIGN:
        send(store, call(method, path, body, stamp=True))
    found = {item: row for (rule, item), row in rows(store, ref).items()
             if rule == "out_of_spec_calls" and row["detail"]["kind"] in g.SPEC_ROW_KINDS}
    assert sorted(found) == sorted(item for *_, item in LEAKS)
    assert all(row["counts"] and row["allowable"] for row in found.values())
    first, *rest_ = found.values()
    made = store.allow_guardrail_row(first["row_id"])
    assert made["guardrail"]["guardrail_contract_version"] == 6  # every proposal caps model calls (DR-327)
    assert made["guardrail"]["rules"]["out_of_spec_calls"]["allowed_operations"] == [first["item"]]
    assert not rows(store, ref)[("out_of_spec_calls", first["item"])]["counts"]
    made = store.allow_guardrail_rows(ref, [row["row_id"] for row in rest_])
    assert made["guardrail"]["rules"]["out_of_spec_calls"]["allowed_operations"] == sorted(found)
    assert not any(row["counts"] for (rule, _), row in rows(store, ref).items() if rule == "out_of_spec_calls"
                   and row["detail"]["kind"] in g.SPEC_ROW_KINDS)


def test_a_stored_v1_index_is_still_read(store, portal):  # noqa: F811
    old = json.loads(json.dumps(portal))
    old["index_version"] = 1
    for op in old["operations"]:
        del op["fields"]
    store.import_api_spec(PORTAL, json.dumps(PORTAL_SPEC).encode())
    store._db.execute("UPDATE api_specs SET index_json = ?, imported_at = ?",  # noqa: SLF001
                      (json.dumps(old), "2026-01-01T00:00:00Z"))
    [listed] = store.api_spec_list()
    assert listed["current"] is True and listed["operations"] == 5
    assert store._api_specs_locked()[PORTAL]["index_version"] == 1  # noqa: SLF001


# ------------------------------------------------ review of c533620


@pytest.mark.parametrize("path, key", [
    (f"/v1/profiles/{REF}", "/v1/profiles/*"),
    ("/auth/token", "/auth/token"),
    ("/v1/files/" + "a" * 33 + "/raw", "/v1/files/*/raw"),
    ("/v2.1/orders/2026-11-30", "/v2.1/orders/*"),
    ("/vault/9f", "/vault/*"),
    ("/files/" + "a" * 32, "/files/" + "a" * 32),
])
def test_an_operation_row_keys_id_like_segments_as_star(path, key):
    assert g.spec_key_path(path) == key


def test_allowing_one_operation_row_covers_the_same_call_on_another_id(portal):
    version = portal_guardrail()
    [row] = spec_rows(g.evaluate_request(version, call("DELETE", f"/v1/profiles/{REF}"), spec=portal)).values()
    assert row["detail"]["path"] == f"/v1/profiles/{REF}"
    rules = g.with_item_allowed(version["rules"], row)
    allowed = {**version, "rules": rules, "guardrail_contract_version": g.contract_version(rules)}
    assert spec_rows(g.evaluate_request(allowed, call("DELETE", "/v1/profiles/zz9"), spec=portal)) == {}
    assert list(spec_rows(g.evaluate_request(allowed, call("DELETE", "/v1/profiles"), spec=portal))) == [
        f"{PORTAL} DELETE /v1/profiles"]


@pytest.mark.parametrize("method, listable", [("M-SEARCH", True), ("PROPFIND", True), ("GET X", False)])
def test_an_unusual_methods_row_is_listable_only_when_its_key_is(portal, method, listable):
    version = portal_guardrail()
    [row] = spec_rows(g.evaluate_request(version, call(method, "/v1/orders"), spec=portal)).values()
    rules = g.with_item_allowed(version["rules"], row)
    problems = g.guardrail_problems({**version, "rules": rules, "guardrail_contract_version": 5})
    assert (problems == []) is listable


def portal_with(**changes) -> dict:
    value = json.loads(json.dumps(PORTAL_SPEC))
    for key, change in changes.items():
        change(value) if callable(change) else value.update({key: change})
    return a.parse_spec(json.dumps(value).encode())


def test_a_server_variables_default_is_its_base_path():
    index = portal_with(servers=[{"url": "https://{env}.support.example/{base}",
                                  "variables": {"env": {"default": "eu"}, "base": {"default": "api"}}}])
    assert index["base_paths"] == ["/api"] and index["operations_complete"] is True
    assert spec_rows(g.evaluate_request(portal_guardrail(), call("GET", "/api/v1/orders"), spec=index)) == {}


def test_a_base_path_variable_without_a_default_flags_no_operation_but_still_fields():
    index = portal_with(servers=[{"url": "https://support.example/{base}", "variables": {"base": {"enum": ["a"]}}}])
    assert index["operations_complete"] is False and not a.summary(index)["operations_checked"]
    assert spec_rows(g.evaluate_request(portal_guardrail(), call("DELETE", "/x/v1/profiles/1"), spec=index)) == {}
    found = spec_rows(g.evaluate_request(portal_guardrail(), call("PATCH", f"/v1/profiles/{REF}", {"tier": "x"}),
                                         spec=index))
    assert list(found) == [f"{PORTAL} PATCH /v1/profiles/{{ref}} tier"]


def test_a_path_items_local_ref_is_followed_and_an_unresolved_one_marks_the_index():
    def moved(value):
        value["components"]["pathItems"] = {"Orders": value["paths"].pop("/v1/orders")}
        value["paths"]["/v1/orders"] = {"$ref": "#/components/pathItems/Orders"}
        value["paths"]["x-internal"] = {"note": "an extension, not a path"}
    index = portal_with(paths=moved)
    assert index["operations_complete"] is True
    assert a.match(index, "GET", "/v1/orders")["operation_id"] == "listOrders"

    def broken(value):
        value["paths"]["/v1/orders"] = {"$ref": "#/components/pathItems/Missing"}
    index = portal_with(paths=broken)
    assert index["operations_complete"] is False
    assert spec_rows(g.evaluate_request(portal_guardrail(), call("GET", "/v1/orders"), spec=index)) == {}


def test_path_and_operation_servers_give_their_own_base_paths():
    def servers(value):
        value["paths"]["/v1/orders"]["servers"] = [{"url": "https://support.example/shop"}]
        value["paths"]["/portal/login"]["post"]["servers"] = [{"url": "/sso"}]
    index = portal_with(paths=servers)
    assert index["operations_complete"] is True
    assert a.match(index, "GET", "/shop/v1/orders")["operation_id"] == "listOrders"
    assert a.match(index, "POST", "/sso/portal/login")["operation_id"] == "login"
    for method, path in (("GET", "/shop/v1/orders"), ("POST", "/sso/portal/login")):
        assert spec_rows(g.evaluate_request(portal_guardrail(), call(method, path), spec=index)) == {}

    def templated(value):
        value["paths"]["/v1/orders"]["get"]["servers"] = [{"url": "/{shop}"}]
    assert portal_with(paths=templated)["operations_complete"] is False


def test_an_empty_allowed_operations_list_saves_as_no_list(store, portal):  # noqa: F811
    ref = _agent(store)
    active = next(v for v in store.guardrail_detail(ref)["versions"] if v["active"])["guardrail"]
    rules = json.loads(json.dumps(active["rules"]))
    rules["out_of_spec_calls"]["allowed_operations"] = []
    made = store.edit_guardrail(active["guardrail_version_id"], rules)
    assert "allowed_operations" not in made["guardrail"]["rules"]["out_of_spec_calls"]
    assert made["guardrail"]["guardrail_contract_version"] == active["guardrail_contract_version"]


def test_the_spec_list_says_whether_fields_and_operations_are_checked(store, portal):  # noqa: F811
    store.import_api_spec(PORTAL, json.dumps(PORTAL_SPEC).encode())
    [listed] = store.api_spec_list()
    assert listed["fields_checked"] is True and listed["operations_checked"] is True
    old = json.loads(json.dumps(portal))
    old["index_version"] = 1
    for op in old["operations"]:
        del op["fields"]
    del old["operations_complete"]
    store._db.execute("UPDATE api_specs SET index_json = ?, imported_at = ?",  # noqa: SLF001
                      (json.dumps(old), "2026-01-01T00:00:00Z"))
    [listed] = store.api_spec_list()
    assert listed["current"] is True and listed["fields_checked"] is False and listed["operations_checked"] is False


# ------------------------------------------------ review of 4e4106f


def test_an_index_the_old_parser_built_flags_no_operation():
    """The v1 parser skipped a templated base path and a `$ref` path item
    without saying so: its index has neither, and a call to either would
    have read as an undefined operation."""
    value = json.loads(json.dumps(PORTAL_SPEC))
    value["servers"] = [{"url": "https://support.example/{base}", "variables": {"base": {"default": "api"}}}]
    value["components"]["pathItems"] = {"Orders": value["paths"].pop("/v1/orders")}
    value["paths"]["/v1/orders"] = {"$ref": "#/components/pathItems/Orders"}
    old = a.parse_spec(json.dumps(value).encode())
    # As v1 wrote it: no base path, no operation behind the $ref, no fields.
    old.update(index_version=1, base_paths=[])
    del old["operations_complete"]
    old["operations"] = [{k: v for k, v in op.items() if k != "fields"}
                         for op in old["operations"] if op["path"] != "/v1/orders"]
    for method, path in (("GET", "/v1/orders"), ("GET", "/api/v1/orders"), ("DELETE", f"/v1/profiles/{REF}")):
        assert spec_rows(g.evaluate_request(portal_guardrail(), call(method, path), spec=old)) == {}, path


@pytest.mark.parametrize("servers", [None, {"url": "/shop"}, [], "x"])
def test_a_servers_that_isnt_a_list_of_servers_is_absent(servers):
    def put(value):
        value["servers"] = [{"url": "https://support.example/api"}]
        value["paths"]["/v1/orders"]["servers"] = servers
        value["paths"]["/v1/orders"]["get"]["servers"] = servers
    index = portal_with(paths=put)
    assert index["operations_complete"] is True
    [op] = [op for op in index["operations"] if op["path"] == "/v1/orders"]
    assert "base_paths" not in op
    assert a.match(index, "GET", "/api/v1/orders")["operation_id"] == "listOrders"


def test_an_acknowledged_spec_row_keeps_allow_this(store, portal):  # noqa: F811
    ref = _agent(store)
    store.import_api_spec(PORTAL, json.dumps(PORTAL_SPEC).encode())
    send(store, call("DELETE", f"/v1/profiles/{REF}", stamp=True), call("GET X", "/v1/orders", stamp=True))
    found = {item: row for (rule, item), row in rows(store, ref).items()
             if rule == "out_of_spec_calls" and row["detail"]["kind"] in g.SPEC_ROW_KINDS}
    odd = found[f"{PORTAL} GET X /v1/orders"]
    assert odd["key_listable"] is False and not odd["allowable"]
    row = found[f"{PORTAL} DELETE /v1/profiles/*"]
    store.acknowledge_guardrail_row(row["row_id"])
    row = rows(store, ref)[("out_of_spec_calls", row["item"])]
    # Allow all doesn't take an acknowledged row; Allow this still can.
    assert row["acknowledged"] and not row["allowable"] and row["key_listable"] is True
    made = store.allow_guardrail_row(row["row_id"])
    assert made["guardrail"]["rules"]["out_of_spec_calls"]["allowed_operations"] == [row["item"]]


# ------------------------------------------------ DR-326: what one import may cost


def _paths(count, operation):
    return {f"/{n}": {"post": operation} for n in range(count)}


_WIDE = {"properties": {f"p{n}": {"type": "string"} for n in range(1900)}}
_WIDE_REF = {"$ref": "#/components/schemas/Wide"}
_LONG_REF = {"$ref": "#/x" + "/a" * 100_000}


@pytest.mark.parametrize("paths, components", [
    # One body with many media types, or a wide schema, that many operations share.
    (_paths(1500, {"requestBody": {"$ref": "#/components/requestBodies/B"}}),
     {"requestBodies": {"B": {"content": {f"a/{n}": {} for n in range(1500)}}}}),
    (_paths(1500, {"requestBody": {"content": {"application/json": {"schema": _WIDE_REF}}}}),
     {"schemas": {"Wide": _WIDE}}),
    # One operation whose media types share a schema with one very long name.
    (_paths(1, {"requestBody": {"content": {
        f"application/{n}+json": {"schema": _WIDE_REF} for n in range(1500)}}}),
     {"schemas": {"Wide": {"properties": {"n" * 700_000: {}}}}}),
    # File media types, each kept with its reason.
    (_paths(1500, {"requestBody": {"$ref": "#/components/requestBodies/B"}}),
     {"requestBodies": {"B": {"content": {f"image/{n}": {} for n in range(400)}}}}),
])
def test_a_small_spec_whose_index_would_be_large_is_refused(monkeypatch, paths, components):
    monkeypatch.setattr(a, "MAX_INDEX_SECONDS", 1000)  # the size decides, on a slow machine too
    raw = spec(paths, components=components)
    assert len(raw) < 1024 * 1024
    with pytest.raises(a.SpecImportError, match="too much to keep: over 8 MiB"):
        a.parse_spec(raw)


@pytest.mark.parametrize("item, components", [
    # What the 5,000 paths of one spec share by a `$ref` to one path item.
    ({"get": {}, "parameters": [{"name": "q", "in": "query"}] * 2000}, {}),
    ({"get": {}, "servers": [{"url": f"https://h/{n % 9}"} for n in range(5000)]}, {}),
    ({"servers": [{"url": f"https://h/{n % 9}"} for n in range(5000)]}, {}),
    ({"get": {"security": [{f"s{n}": [] for n in range(20_000)}]}}, {}),
    ({"get": {"summary": "a " * 100_000}}, {}),
    ({"$ref": "#/none", **{f"x-{n}": 1 for n in range(20_000)}}, {}),
    ({"get": {}, "parameters": [{"$ref": "#/components/parameters/A"}] * 50}, {"parameters": {"A": _LONG_REF}}),
    # Each operation's own wrapper around one wide schema.
    ({"post": {"requestBody": {"content": {f"application/{n}+json": {"schema": {"allOf": [_WIDE_REF]}}
                                           for n in range(200)}}}}, {"schemas": {"Wide": _WIDE}}),
])
def test_a_small_spec_that_would_take_long_to_read_is_refused(monkeypatch, item, components):
    monkeypatch.setattr(a, "MAX_INDEX_SECONDS", 0.2)
    raw = spec({f"/{n}": {"$ref": "#/components/pathItems/I"} for n in range(5000)},
               components={"pathItems": {"I": item}, **components})
    assert len(raw) < 1024 * 1024
    with pytest.raises(a.SpecImportError, match="too much to read"):
        a.parse_spec(raw)


def test_a_server_url_its_variables_make_very_long_leaves_the_bases_unknown():
    variables = {"v": {"default": "a" * 1000}}
    raw = spec({"/a": {"get": {}}}, servers=[{"url": "/{v}" * 5, "variables": variables},
                                             {"url": "/{v}" * 100_000, "variables": variables}])
    index = a.parse_spec(raw)
    assert index["base_paths"] == [("/" + "a" * 1000) * 5]
    assert index["operations_complete"] is False


def test_a_very_long_blank_property_name_is_cut_in_its_reason():
    raw = spec({"/a": body_op({"application/json": {"schema": {"properties": {" " * 5000: {"format": "binary"}}}}})})
    [reason] = a.parse_spec(raw)["operations"][0]["media"]["application/json"]
    assert len(reason) < 2 * a.MAX_TEXT


def test_a_schema_many_operations_share_is_read_once(monkeypatch):
    read, body_fields = [], a._body_fields  # noqa: SLF001
    monkeypatch.setattr(a, "_body_fields", lambda walk, schema: read.append(1) or body_fields(walk, schema))
    raw = spec(_paths(200, {"requestBody": {"content": {"application/json": {"schema": _WIDE_REF}}}}),
               components={"schemas": {"Wide": _WIDE}})
    operations = a.parse_spec(raw)["operations"]
    assert read == [1] and len(operations) == 200
    assert all(len(op["fields"]["application/json"]["listed"]) == 1900 for op in operations)


def test_schemas_that_differ_are_read_apart():
    def body(name):
        return {"requestBody": {"content": {"application/json": {"schema": {"properties": {name: {"type": "string"}}}}}}}

    raw = spec({"/a": {"post": body("one")}, "/b": {"post": body("two")}, "/c": {"post": body("file")}})
    operations = {op["path"]: op for op in a.parse_spec(raw)["operations"]}
    assert [operations[path]["fields"]["application/json"]["listed"] for path in ("/a", "/b", "/c")] == [
        ["one"], ["two"], ["file"]]
