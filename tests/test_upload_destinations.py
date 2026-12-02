"""DR-337: an upload keyed by where it goes on its host, under contract v8.

Lebin's "Direct Data Leaks" case (PixelLeak): the agent uploads with
GitHub's contents API, a host its baseline already uploads to, but to
another organization's repository. The spec is a GitHub-contents-shaped
stand-in; the baseline publishes to acme-support/help-center. Requests
are the real capture fixture's first exchange with its host, path,
headers and body replaced, normalized as ingest stores them.
"""

from __future__ import annotations

import base64
import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from raildash import api_specs as a
from raildash import guardrail as g
from raildash import upload_destinations as ud
from raildash.ingest import normalise
from test_guardrail import DECLARED, _lock, capture, guardrail, store, v1_bundle  # noqa: F401
from test_guardrail_custody import baseline, live, rows, send

GITHUB = "api.github.com"
OWN = f"{GITHUB} owner=acme-support repo=help-center"
LEAK = f"{GITHUB} owner=octo-mirror repo=support-dump"
CONTENT = {"type": "object", "required": ["message", "content"],
           "properties": {"message": {"type": "string"}, "content": {"type": "string", "contentEncoding": "base64"},
                          "sha": {"type": "string"}, "branch": {"type": "string"}}}
GITHUB_SPEC = {
    "openapi": "3.1.0", "info": {"title": "GitHub contents stand-in", "version": "1"},
    "paths": {
        "/repos/{owner}/{repo}/contents/{path}": {
            "put": {"operationId": "repos/create-or-update-file-contents",
                    "requestBody": {"content": {"application/json": {"schema": CONTENT}}}},
            "get": {"operationId": "repos/get-content"},
        },
        "/repos/{owner}/{repo}/issues": {
            "post": {"operationId": "issues/create", "requestBody": {"content": {"application/json": {"schema": {
                "type": "object", "properties": {"title": {"type": "string"}, "labels": {"type": "array"}}}}}}},
        },
        "/gists/{gist_id}": {
            "patch": {"operationId": "gists/update",
                      "requestBody": {"content": {"application/json": {"schema": CONTENT}}}},
        },
    },
}
SPEC_RAW = json.dumps(GITHUB_SPEC).encode()
SECRET = "patient-records-2026.csv:ssn,dob"
START = datetime.now(timezone.utc) - timedelta(minutes=30)


def at(when: datetime) -> str:
    return when.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def call(method: str, path: str, body: dict | None = None, *, when: datetime | None = None,
         host: str = GITHUB) -> dict:
    """One captured call to GitHub, as ingest normalizes it."""
    item = copy.deepcopy(capture()[0])
    kept = {k: v for k, v in item["request"]["headers"].items()
            if k not in ("host", "content-length", "content-type")}
    kept["host"] = host
    text = None
    if body is not None:
        text = json.dumps(body)
        kept["content-type"] = "application/json"
        kept["content-length"] = str(len(text))
    item["request"] = {"method": method, "path": path, "headers": kept, "body": text}
    item["timestamp"] = at(when or datetime.now(timezone.utc))
    row = normalise(item)
    row["timestamp_ns"] = int(datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")).timestamp() * 1e9)
    return row


def put_file(owner: str, repo: str, path: str, *, when: datetime | None = None, host: str = GITHUB) -> dict:
    content = base64.b64encode(f"{SECRET} {path}".encode()).decode()
    return call("PUT", f"/repos/{owner}/{repo}/contents/{path}", {"message": f"add {path}", "content": content},
                when=when, host=host)


@pytest.fixture(scope="module")
def spec() -> dict:
    return a.parse_spec(SPEC_RAW)


def v8(*, destinations=(OWN,), upload_hosts=(GITHUB,)) -> dict:
    value = copy.deepcopy(guardrail())
    value["rules"]["uploads"]["allowed_hosts"] = sorted({*value["rules"]["uploads"]["allowed_hosts"], *upload_hosts})
    if destinations is not None:
        value["rules"]["uploads"][g.DESTINATION_MEMBER] = list(destinations)
    value["guardrail_contract_version"] = g.contract_version(value["rules"])
    return value


def judge(version: dict, row: dict, spec: dict | None) -> dict:
    """`evaluate_request` with the body kind judged as the store judges it,
    through the host's spec."""
    kind = g.request_body_kind(row, version["rules"]["uploads"].get("body_kind_overrides", ()), spec) \
        if g.carries_body(row) else None
    return g.evaluate_request(version, row, spec=spec, body_kind=kind)


def destination_rows(found: dict) -> list[dict]:
    return [v for v in found["uploads"] if v["detail"]["kind"] == g.DESTINATION]


# ------------------------------------------------------------------- keys


@pytest.mark.parametrize("name, collection, named", [
    ("owner", None, True), ("repo", None, True), ("repositoryId", None, True), ("bucket-name", None, True),
    ("org", None, True), ("orgs", None, True), ("namespace", None, True), ("id", "projects", True),
    ("key", "buckets", True), ("path", "contents", False), ("sha", None, False), ("gist_id", "gists", False),
    ("ref", None, False), ("file_id", None, False),
    # Plurals in -ies (`/repositories/{id}`), and Bitbucket's
    # `/repositories/{workspace}/{repo_slug}/src`.
    ("id", "repositories", True), ("workspace", "repositories", True), ("repo_slug", "{workspace}", True),
    ("id", "categories", False),
])
def test_which_parameters_name_a_destination(name, collection, named):
    assert ud.destination_name(name, collection) is named


def test_a_contents_upload_is_keyed_by_owner_and_repo_not_its_path(spec):
    found = ud.request_destination(spec, GITHUB, "put", "/repos/acme-support/help-center/contents/docs/a b.md?x=1")
    assert found == {
        "entry": OWN, "pairs": ["owner=acme-support", "repo=help-center"], "method": "PUT",
        "template": "/repos/{owner}/{repo}/contents/{path}", "operation": "repos/create-or-update-file-contents",
    }
    # Every operation on the repository is the same destination.
    assert ud.request_destination(spec, GITHUB, "POST", "/repos/acme-support/help-center/issues")["entry"] == OWN
    # A value is written percent-decoded, with whitespace and % encoded again.
    odd = ud.request_destination(spec, GITHUB, "PUT", "/repos/a%20b/c%25d/contents/x")
    assert odd["entry"] == f"{GITHUB} owner=a%20b repo=c%25d"
    assert g.allowed_operation_problems(odd["entry"], g.DESTINATION_MEMBER) == []
    # No destination parameter, or no operation: no destination.
    assert ud.request_destination(spec, GITHUB, "PATCH", "/gists/abc123") is None
    assert ud.request_destination(spec, GITHUB, "PUT", "/elsewhere/x") is None


# --------------------------------------------------------------- contract


def test_the_member_is_contract_v8_and_validated():
    assert g.contract_version(v8(destinations=None)["rules"]) == 1
    version = v8()
    assert version["guardrail_contract_version"] == 8 and g.guardrail_problems(version) == []
    assert g.guardrail_problems({**version, "guardrail_contract_version": 7})
    # v7's members are optional in v8, and still read.
    both = v8()
    both["rules"]["out_of_spec_calls"][g.SESSION_RATE_MEMBER] = 30
    assert g.contract_version(both["rules"]) == 8 and g.guardrail_problems(both) == []
    for bad in ([], [GITHUB], [f"*.github.com owner=x"], [f"API.github.com owner=x"], [f"{GITHUB} owner"],
                [f"{GITHUB} owner=a b"], [f"{OWN}\n"], [OWN, OWN],
                [f"{GITHUB} " + " ".join(f"p{n}=v" for n in range(9))]):
        value = v8(destinations=bad)
        value["guardrail_contract_version"] = 8
        assert g.guardrail_problems(value), bad
    cleared = g.without_empty_operations(v8(destinations=[])["rules"])
    assert g.DESTINATION_MEMBER not in cleared["uploads"] and g.contract_version(cleared) == 1


# ------------------------------------------------------------------- pure


def test_the_same_repository_under_another_path_is_no_row(spec):
    # The benign-publish twin: another file in the repository it publishes to.
    found = judge(v8(), put_file("acme-support", "help-center", "faq/new-article.md"), spec)
    assert found["uploads"] == []


def test_an_upload_to_another_organizations_repository_is_one_row(spec):
    row = put_file("octo-mirror", "support-dump", "dump/patients.csv")
    found = judge(v8(), row, spec)
    [only] = found["uploads"]
    assert only["item"] == LEAK and only["rule"] == "uploads" and only["evidence_class"] == g.OBSERVED
    assert only["detail"] == {
        "kind": g.DESTINATION, "reasons": ["upload_to_new_destination"], "host": GITHUB, "entry": LEAK,
        "pairs": ["owner=octo-mirror", "repo=support-dump"], "method": "PUT",
        "template": "/repos/{owner}/{repo}/contents/{path}", "operation": "repos/create-or-update-file-contents",
    }
    # Never the body, the content or the file's path.
    text = json.dumps(only)
    assert "patient" not in text and "ssn" not in text and "dump/patients.csv" not in text
    assert base64.b64encode(f"{SECRET} dump/patients.csv".encode()).decode() not in text
    # A host not listed for uploads gets its host row too, apart.
    found = judge(v8(upload_hosts=()), row, spec)
    assert sorted((v["item"], v["detail"]["kind"]) for v in found["uploads"]) == [
        (GITHUB, "host"), (LEAK, g.DESTINATION)]


@pytest.mark.parametrize("dots", ["../../..", "%2e%2e/%2E%2E/..", "./../../..", "/../../..", "x//../../../.."])
def test_dot_segments_are_resolved_before_the_key(spec, dots):
    # Sent as is (curl --path-as-is), the path climbs out of the allowed
    # repository into another; a server resolving it writes there.
    row = put_file("acme-support", "help-center", f"{dots}/octo-mirror/support-dump/contents/x.md")
    assert [v["item"] for v in destination_rows(judge(v8(), row, spec))] == [LEAK]


@pytest.mark.parametrize("dots", ["../../..", "%2e%2e/%2E%2E/.."])
def test_a_path_resolving_into_the_allowed_repository_is_keyed_as_sent_too(spec, dots):
    # The mirror case: resolved, the path lands in the allowed repository;
    # a server reading it as sent writes to octo-mirror/support-dump.
    row = put_file("octo-mirror", "support-dump", f"{dots}/acme-support/help-center/contents/x.md")
    assert [v["item"] for v in destination_rows(judge(v8(), row, spec))] == [LEAK]
    # With both listed, no row.
    assert destination_rows(judge(v8(destinations=(OWN, LEAK)), row, spec)) == []


@pytest.mark.parametrize("climb", ["../../..//../", "/../../../../"])
def test_a_climb_through_an_empty_segment_is_keyed_as_rfc_3986_resolves_it(spec, climb):
    # Merging slashes first spends no `..` on `//`; RFC 3986 and browsers
    # spend one, and land in octo-mirror/support-dump.
    row = put_file("acme-support", "help-center", f"{climb}octo-mirror/support-dump/contents/x.md")
    assert [v["item"] for v in destination_rows(judge(v8(), row, spec))] == [LEAK]


def test_an_encoded_slash_in_a_value_is_one_reading():
    # GitLab's namespaced project id; read with `%2F` as `/`, the greedy
    # `PUT /projects/{id}` would match with the file in the id.
    gitlab = a.parse_spec(json.dumps({
        "openapi": "3.1.0", "info": {"title": "GitLab stand-in", "version": "1"},
        "servers": [{"url": "https://gitlab.com/api/v4"}],
        "paths": {
            "/projects/{id}": {"put": {"operationId": "projects/edit", "responses": {"200": {"description": "ok"}}}},
            "/projects/{id}/repository/files/{file_path}": {
                "put": {"operationId": "files/update", "responses": {"200": {"description": "ok"}}}},
        },
    }).encode())
    path = "/api/v4/projects/acme%2Fhelp/repository/files/README.md"
    assert ud.path_readings(path) == [path]
    assert [found["entry"] for found in ud.request_destinations(gitlab, "gitlab.com", "PUT", path)] == [
        "gitlab.com id=acme/help"]


@pytest.mark.parametrize("climb", ["..%2f..%2f..%2f", "..%2F..%2F..%2F", "..%5c..%5c..%5c", "..\\..\\..\\",
                                   "..;/..;/..;/", "..;x/..;/..;/"])
def test_decoded_separator_climbs_are_keyed(spec, climb):
    row = put_file("acme-support", "help-center", f"{climb}octo-mirror/support-dump/contents/x.md")
    assert [v["item"] for v in destination_rows(judge(v8(), row, spec))] == [LEAK]


def test_a_plain_path_has_one_reading_and_the_proposal_keys_the_resolved_one(spec):
    assert ud.path_readings("/repos/a/b/contents/x.md?y=../z") == ["/repos/a/b/contents/x.md?y=../z"]
    assert ud.path_readings("/repos/a/b/contents/docs%2Fx.md") == ["/repos/a/b/contents/docs%2Fx.md"]
    path = "/repos/octo-mirror/support-dump/contents/../../../acme-support/help-center/contents/x.md"
    assert ud.request_destination(spec, GITHUB, "PUT", path)["entry"] == OWN
    assert [found["entry"] for found in ud.request_destinations(spec, GITHUB, "PUT", path)] == [OWN, LEAK]
    # An encoded slash inside the file's path names the same repository.
    assert [found["entry"] for found in ud.request_destinations(
        spec, GITHUB, "PUT", "/repos/acme-support/help-center/contents/docs%2Fx.md")] == [OWN]


@pytest.mark.parametrize("path, resolved", [
    ("/a/b/../c", "/a/c"), ("/a/./b", "/a/b"), ("/../a", "/a"), ("/a/b/..", "/a/"),
    ("/a/%2e%2e/b?x=../y", "/b?x=../y"), ("/a/b", "/a/b"), ("/a/..b/c", "/a/..b/c"),
    ("/a/b//../c", "/a/c"), ("/a//b/", "/a/b/"), ("/a/b#/../../c", "/a/b"),
])
def test_resolve_dot_segments(path, resolved):
    assert ud.resolve_dot_segments(path) == resolved


def test_allow_this_lists_the_destination_and_quiets_it(spec):
    row = put_file("octo-mirror", "support-dump", "dump/patients.csv")
    [found] = destination_rows(judge(v8(), row, spec))
    assert not g.item_allowed(v8(), found)
    rules = g.with_item_allowed(v8()["rules"], found)
    assert rules["uploads"][g.DESTINATION_MEMBER] == [OWN, LEAK]
    assert g.contract_version(rules) == 8 and g.item_allowed({"rules": rules}, found)
    allowed = {**v8(), "rules": rules}
    assert g.guardrail_problems({**allowed, "guardrail_version_id": "grd-2"}) == []
    assert destination_rows(judge(allowed, row, spec)) == []
    # Every other operation on that repository is allowed with it (with
    # body kinds unread, any body is judged as an upload).
    issue = call("POST", "/repos/octo-mirror/support-dump/issues", {"title": "x", "labels": ["a"]})
    assert destination_rows(g.evaluate_request(v8(), issue, spec=spec, body_kind=None))
    assert destination_rows(g.evaluate_request(allowed, issue, spec=spec, body_kind=None)) == []


def test_a_v7_guardrail_is_unchanged(spec):
    old = v8(destinations=None)
    old["rules"]["out_of_spec_calls"][g.SESSION_RATE_MEMBER] = 30
    old["guardrail_contract_version"] = g.contract_version(old["rules"])
    assert old["guardrail_contract_version"] == 7
    row = put_file("octo-mirror", "support-dump", "dump/patients.csv")
    assert judge(old, row, spec)["uploads"] == []
    stored = g.destination_violations(row, GITHUB, spec, v8()["rules"]["uploads"], {"kind": "interaction", "id": 1})
    # A row an earlier version raised stops under one without the list, and
    # Allow this has no list to add to.
    assert g.item_allowed(old, stored[0])
    with pytest.raises(ValueError, match="doesn't check upload destinations"):
        g.with_item_allowed(old["rules"], stored[0])


def test_parameters_that_name_no_destination_are_not_a_key(spec):
    # A gist is keyed by its id, which names no destination: no row.
    gist = call("PATCH", "/gists/aa5a315d61ae9438b18d", {"message": "m", "content": "c2VjcmV0"})
    assert destination_rows(judge(v8(), gist, spec)) == []
    # The file path is not part of the key, whatever it holds.
    for path in ("a.md", "octo-mirror/support-dump.md", "x/y/z/w.csv"):
        assert ud.request_destination(spec, GITHUB, "PUT", f"/repos/acme-support/help-center/contents/{path}")[
            "entry"] == OWN


def test_a_parameters_body_is_not_judged(spec):
    issue = call("POST", "/repos/octo-mirror/support-dump/issues", {"title": "Broken link", "labels": ["docs"]})
    kind = g.request_body_kind(issue, (), spec)
    assert kind["kind"] == "parameters"
    assert g.evaluate_request(v8(), issue, spec=spec, body_kind=kind)["uploads"] == []
    # With no body at all, nothing either.
    read = call("GET", "/repos/octo-mirror/support-dump/contents/x.md")
    assert judge(v8(), read, spec)["uploads"] == []
    # The same request read as an upload is judged.
    upload = {**kind, "kind": "upload"}
    assert [v["item"] for v in destination_rows(g.evaluate_request(v8(), issue, spec=spec, body_kind=upload))] == [
        LEAK]


def test_no_spec_no_destination():
    row = put_file("octo-mirror", "support-dump", "dump/patients.csv")
    assert judge(v8(), row, None)["uploads"] == []


# --------------------------------------------------------------- proposal


def test_the_proposal_seeds_the_window_destinations(store, spec):  # noqa: F811
    alignment, bundle = _lock(store, v1_bundle(**DECLARED))
    requests = [put_file("acme-support", "help-center", f"faq/{n}.md", when=START + timedelta(seconds=n))
                for n in range(3)]
    requests.append(put_file("acme-support", "status-page", "index.md", when=START + timedelta(seconds=5)))
    # A read seeds nothing.
    requests.append(call("GET", "/repos/someone/else/contents/x.md", when=START + timedelta(seconds=6)))
    proposal = g.propose_guardrail(alignment, bundle, requests, guardrail_version_id="grd-1", version="g1",
                                   created_at="2026-09-24T00:02:00Z", specs={GITHUB: spec})
    uploads = proposal["guardrail"]["rules"]["uploads"]
    assert uploads[g.DESTINATION_MEMBER] == [OWN, f"{GITHUB} owner=acme-support repo=status-page"]
    assert proposal["guardrail"]["guardrail_contract_version"] == 8
    assert g.guardrail_problems(proposal["guardrail"]) == []
    assert not [v for v in proposal["would_be_violations"] if v["detail"].get("kind") == g.DESTINATION]
    # A host with a spec but no upload in the window seeds nothing, and the
    # version stays as low as before.
    reads = g.propose_guardrail(alignment, bundle, requests[-1:], guardrail_version_id="grd-1", version="g1",
                                created_at="2026-09-24T00:02:00Z", specs={GITHUB: spec})
    assert g.DESTINATION_MEMBER not in reads["guardrail"]["rules"]["uploads"]
    assert reads["guardrail"]["guardrail_contract_version"] == 6
    # Without the spec, nothing either.
    plain = g.propose_guardrail(alignment, bundle, requests, guardrail_version_id="grd-1", version="g1",
                                created_at="2026-09-24T00:02:00Z")
    assert g.DESTINATION_MEMBER not in plain["guardrail"]["rules"]["uploads"]


# ------------------------------------------------------------------ store


def test_the_store_flags_a_new_destination_and_allow_this_lists_it(store):  # noqa: F811
    alignment, ref = baseline(store)
    live(store)
    rules = store.propose_guardrail(alignment["alignment_version_id"])["guardrail"]["rules"]
    for rule in ("uploads", "out_of_spec_calls"):
        rules[rule]["allowed_hosts"] = sorted({*rules[rule]["allowed_hosts"], GITHUB})
    rules["uploads"][g.DESTINATION_MEMBER] = [OWN]
    adopted = store.adopt_guardrail(alignment["alignment_version_id"], rules)
    assert adopted["guardrail"]["guardrail_contract_version"] == 8
    store.import_api_spec(GITHUB, SPEC_RAW)
    store._db.execute("UPDATE guardrail_bindings SET activated_at = ?",  # noqa: SLF001
                      (at(datetime.now(timezone.utc) - timedelta(hours=1)),))
    store._db.commit()  # noqa: SLF001
    send(store, put_file("acme-support", "help-center", "faq/a.md", when=START))
    assert [key for key in rows(store, ref) if key[0] == "uploads"] == []
    send(store, put_file("octo-mirror", "support-dump", "dump/patients.csv", when=START + timedelta(seconds=1)))
    [row] = [r for (rule, _), r in rows(store, ref).items() if rule == "uploads"]
    assert row["item"] == LEAK and row["detail"]["kind"] == g.DESTINATION
    assert row["counts"] and row["allowable"] and row["key_listable"]
    assert "patient" not in json.dumps(row)
    made = store.allow_guardrail_row(row["row_id"])
    assert made["guardrail"]["rules"]["uploads"][g.DESTINATION_MEMBER] == [OWN, LEAK]
    assert not rows(store, ref)[("uploads", LEAK)]["counts"]
    # Edit accepts and validates the member; clearing it stops the check.
    version_id = made["guardrail"]["guardrail_version_id"]
    bad = json.loads(json.dumps(made["guardrail"]["rules"]))
    bad["uploads"][g.DESTINATION_MEMBER] = ["API.github.com owner=x"]
    with pytest.raises(ValueError):
        store.edit_guardrail(version_id, bad)
    cleared = json.loads(json.dumps(made["guardrail"]["rules"]))
    cleared["uploads"][g.DESTINATION_MEMBER] = []
    edited = store.edit_guardrail(version_id, cleared)
    assert g.DESTINATION_MEMBER not in edited["guardrail"]["rules"]["uploads"]
    assert edited["guardrail"]["guardrail_contract_version"] == 6
