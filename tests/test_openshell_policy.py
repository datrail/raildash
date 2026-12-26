"""DR-248 (DR-194 M2): an OpenShell sandbox's policy, imported beside the ASP.

The fixtures under `fixtures/openshell-0.1.3/` are OpenShell 0.1.3's own
output (that directory's README says how they were recorded). The proposal
cases use `test_guardrail`'s real capture and `test_guardrail_egress`'s
OpenShell egress value.
"""

from __future__ import annotations

import json
from contextlib import closing
from datetime import timedelta
from pathlib import Path

import pytest

from raildash import guardrail as g
from raildash import guardrail_store
from raildash import openshell_policy as osp
from raildash.store import Store
from test_guardrail import DECLARED, _lock, _propose, stored_requests, v1_bundle
from test_guardrail_custody import asp, baseline, load, request, send
from test_guardrail_egress import egress

FIXTURES = Path(__file__).parent / "fixtures" / "openshell-0.1.3"


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def endpoints(name: str) -> dict[tuple[str, str | None], dict]:
    return {(e["rule"], e["host"]): e for e in osp.parse_policy(fixture(name))["endpoints"]}


@pytest.fixture
def store(tmp_path):
    db = Store(tmp_path / "openshell.db")
    yield db
    db.close()


# ------------------------------------------------------------------ parsing


def test_the_policy_only_yaml_reads_as_one_row_per_endpoint():
    record = osp.parse_policy(fixture("base.policy-only.yaml"))
    assert record["format"] == "yaml"
    # The YAML carries no revision and doesn't say where the policy came from.
    assert (record["revision"], record["policy_source"], record["sandbox"]) == (None, None, None)
    binary = ["/usr/local/bin/python3.13"]
    assert record["endpoints"] == [
        {"rule": "example_wildcard", "rule_name": "example-wildcard", "provider": None,
         "host": "*.example.com", "ports": [443, 8443], "path": None, "protocol": "rest",
         "enforcement": "audit", "access": "read-write", "rules": [], "deny_rules": 0,
         "allowed_ips": [], "binaries": binary, "body_allowed": True},
        {"rule": "github_api", "rule_name": "github-api-readonly", "provider": None,
         "host": "api.github.com", "ports": [443], "path": None, "protocol": "rest",
         "enforcement": "enforce", "access": "read-only", "rules": [], "deny_rules": 0,
         "allowed_ips": [], "binaries": binary, "body_allowed": False},
        {"rule": "github_uploads", "rule_name": "github-uploads", "provider": None,
         "host": "uploads.github.com", "ports": [443], "path": None, "protocol": "rest",
         "enforcement": "enforce", "access": None,
         "rules": ["GET /repos/**", "POST /repos/*/*/releases/*/assets"], "deny_rules": 0,
         "allowed_ips": [], "binaries": binary, "body_allowed": True},
        {"rule": "raw_content", "rule_name": "raw-content", "provider": None,
         "host": "raw.githubusercontent.com", "ports": [443], "path": None, "protocol": None,
         "enforcement": None, "access": None, "rules": [], "deny_rules": 0,
         "allowed_ips": [], "binaries": [*binary, "/usr/bin/curl"], "body_allowed": True},
    ]


def test_the_json_views_carry_the_revision_and_read_as_the_same_policy():
    yaml_record = osp.parse_policy(fixture("base.policy-only.yaml"))
    full = osp.parse_policy(fixture("base.policy-full.json"))
    sandbox = osp.parse_policy(fixture("base.sandbox-get.json"))
    assert (full["format"], full["revision"], full["policy_source"]) == ("json", 1, "sandbox")
    assert (sandbox["revision"], sandbox["policy_source"], sandbox["sandbox"]) == (1, "sandbox", "fx-base")
    assert full["endpoints"] == sandbox["endpoints"] == yaml_record["endpoints"]
    assert full["digest"] == sandbox["digest"] == yaml_record["digest"]
    newer = osp.parse_policy(fixture("base.policy-only-rev2.yaml"))
    assert newer["digest"] != yaml_record["digest"]
    assert [e["host"] for e in newer["endpoints"] if e["host"] not in
            {e["host"] for e in yaml_record["endpoints"]}] == ["api.openai.com"]


def test_a_global_policy_says_so_only_in_its_json_views():
    assert osp.parse_policy(fixture("global.policy-only.yaml"))["policy_source"] is None
    sandbox = osp.parse_policy(fixture("global.sandbox-get.json"))
    assert (sandbox["revision"], sandbox["policy_source"]) == (2, "global")
    stored = osp.parse_policy(fixture("global.policy-get-global.json"))
    assert (stored["revision"], stored["policy_source"]) == (1, "global")
    assert [e["host"] for e in stored["endpoints"]] == ["pypi.org", "files.pythonhosted.org"]
    assert stored["endpoints"][0]["binaries"] == ["/usr/local/bin/python3.13", "/usr/local/bin/pip*"]


def test_provider_rules_are_labelled_with_their_provider():
    pypi = endpoints("provider-pypi.policy-only.yaml")
    rule = pypi[("_provider_fx_pypi", "pypi.org")]
    assert rule["provider"] == "fx_pypi"
    # The pypi profile's endpoints are L4: no protocol, no enforcement.
    assert (rule["protocol"], rule["enforcement"], rule["body_allowed"]) == (None, None, True)
    assert pypi[("github_api", "api.github.com")]["provider"] is None
    github = osp.parse_policy(fixture("provider-github.policy-only.yaml"))["endpoints"]
    mine = [e for e in github if e["provider"] == "fx_github"]
    assert [(e["host"], e["path"], e["protocol"], e["access"], e["body_allowed"]) for e in mine] == [
        ("api.github.com", None, "rest", "read-only", False),
        # A read-only GraphQL query is still a POST with a body.
        ("api.github.com", "/graphql", "graphql", "read-only", True),
        # Its rules allow POST to git-upload-pack.
        ("github.com", None, "rest", None, True),
    ]
    assert mine[2]["rules"] == ["GET **", "HEAD **", "OPTIONS **", "POST /**/git-upload-pack"]


def test_an_mcp_endpoint_lists_its_rules_by_method_and_tool():
    [endpoint] = osp.parse_policy(fixture("mcp.policy-only.yaml"))["endpoints"]
    assert (endpoint["host"], endpoint["path"], endpoint["protocol"]) == ("mcp.example.com", "/mcp", "mcp")
    assert endpoint["rules"] == ["initialize", "notifications/initialized", "tools/list",
                                 "tools/call search_docs", "tools/call read_page"]
    assert endpoint["body_allowed"] is True
    assert osp.endpoint_label(endpoint) == "mcp.example.com:443"


def test_allowed_ips_with_and_without_a_host():
    found = endpoints("allowed-ips.policy-only.yaml")
    limited = found[("internal_api", "api.corp.example.com")]
    assert limited["allowed_ips"] == ["10.20.0.0/16"]
    assert osp.not_representable(limited) is None
    hostless = found[("lab_subnet", None)]
    assert hostless["allowed_ips"] == ["10.30.0.0/24", "10.31.0.0/24"]
    assert osp.endpoint_label(hostless) == "any host in 10.30.0.0/24, 10.31.0.0/24:8080"
    assert osp.not_representable(hostless) == osp.NOT_REPRESENTABLE_HOSTLESS


@pytest.mark.parametrize(("raw", "message"), [
    # `--policy-only` for a sandbox that doesn't exist prints nothing on stdout.
    (b"", "the file is empty"),
    (b"  \n", "the file is empty"),
    # ... and this on stderr, which a user saving with 2>&1 uploads.
    (fixture("missing-sandbox.stderr.txt"), "OpenShell's error output: .*sandbox not found"),
    (b"version: 1\nnetwork_policies:\n  a:\n    endpoints: [ {host: x", "not valid YAML"),
    (b'{"policy": ', "not valid JSON"),
    (b"\xff\xfe", "not UTF-8"),
    (b"- a\n- b\n", "not an OpenShell policy"),
    (b"name: something else\n", "no `version` or `network_policies`"),
    (b"version: 2\nnetwork_policies: {}\n", "policy version 2"),
    (b"version: 1\nnetwork_policies: [a, b]\n", "not a mapping of rules"),
    (b"version: 1\nnetwork_policies:\n  a: {endpoints: [{port: 443}]}\n", "neither a host nor allowed_ips"),
    (b"version: 1\nnetwork_policies:\n  a: {endpoints: [{host: x.example, port: '443'}]}\n", "not a TCP port"),
    (b"version: 1\nnetwork_policies:\n  a: {endpoints: [{host: x.example, port: 70000}]}\n", "not a TCP port"),
    (b"version: 1\nnetwork_policies:\n  a: {endpoints: {host: x.example}}\n", "not a list"),
    (b"version: 1\nnetwork_policies:\n  a: {binaries: [{name: x}]}\n", "no path"),
    (b"version: 1\nnetwork_policies:\n  a: {endpoints: [{host: x.example, rules: [{deny: {}}]}]}\n", "no allow"),
    (b"version: 1\nnetwork_policies:\n  a: {}\n  a: {}\n", "duplicate key"),
    (b"version: 1\nx: &a [1]\ny: *a\n", "aliases are not accepted"),
    (b"version: 1\nx: !!int y\n", "can't be read"),
    pytest.param(b"version: 0x" + b"f" * 5000 + b"\n", "a number of more than", id="long-hex"),
    (b'version: 1\nnetwork_policies: {"\\ud800": {}}\n', "surrogate"),
    (b"version: 1\n# " + b"x" * osp.MAX_POLICY_BYTES, "over 256 KiB"),
    # A JSON view without its policy body (`policy get` without --full)
    # carries a top-level `version` too, and is still no policy.
    (b'{"active_version": 1, "version": 1, "hash": "ab"}', "JSON view with no `policy`"),
    (b'{"version": 1, "policy": null}', "JSON view with no `policy`"),
    (b'{"version": 1, "network_policies": {}, "network_policies": {}}', "duplicate key"),
    (b"version: true\nnetwork_policies: {}\n", "policy version True"),
    (b"version: 1\n? [a, b]\n: c\n", "mapping key must be a scalar"),
    (b"version: 1\nx: " + b"[" * 50_000, "nested too deeply|not valid YAML"),
    (b'{"policy": ' + b"[" * 50_000, "nested too deeply|not valid JSON"),
])
def test_a_file_that_isnt_a_policy_is_an_error_never_an_empty_list(raw, message):
    with pytest.raises(osp.PolicyImportError, match=message):
        osp.parse_policy(raw)


def test_a_document_json_reads_but_cannot_write_is_refused(monkeypatch):
    """Python 3.15 reads JSON nested deeper than it can write."""
    deep: dict = {}
    for _ in range(100_000):
        deep = {"a": deep}
    monkeypatch.setattr(osp, "_load", lambda raw: ("json", {"version": 1, "network_policies": {}, "x": deep}))
    with pytest.raises(osp.PolicyImportError, match="nested too deeply"):
        osp.parse_policy(b"")


def test_a_character_written_as_two_escapes_is_read_as_one():
    raw = b'version: 1\nnote: "a \\ud83d\\ude00"\nnetwork_policies: {"\\ud83d\\ude00": {}}\n'
    assert osp.load_yaml(raw.decode()) == {
        "version": 1, "note": "a \U0001f600", "network_policies": {"\U0001f600": {}}}
    assert osp.parse_policy(raw)["endpoints"] == []


def test_a_policy_with_no_network_rules_is_one_with_no_endpoints():
    # Not a failure: OpenShell's deny-by-default with nothing allowed.
    assert osp.parse_policy(b"version: 1\nfilesystem_policy: {read_only: [/usr]}\n")["endpoints"] == []


SECRET = "s3cr3t-must-not-be-stored"
WITH_CREDENTIALS = f"""
version: 1
network_policies:
  signed:
    name: signed
    endpoints:
      - host: bedrock.us-east-1.amazonaws.com
        port: 443
        protocol: rest
        access: read-write
        credential_signing: aws-sigv4
        signing_service: bedrock
        signing_region: us-east-1
        credential_binding: {{provider: {SECRET}}}
        password: {SECRET}
        rules:
          - allow: {{method: POST, path: /model/*, query: {{token: {SECRET}}}}}
    binaries: [{{path: /usr/bin/agent}}]
network_middlewares:
  audit_hook:
    name: audit-hook
    middleware: webhook
    config: {{url: https://hooks.example, token: {SECRET}}}
""".encode()


def test_credential_fields_never_reach_storage(store):
    """§5: only an allow-list of endpoint fields is kept. A middleware's
    config, signing settings, a credential binding, a rule's query values
    and any field this RailDash doesn't know are dropped before storage."""
    record = osp.parse_policy(WITH_CREDENTIALS)
    assert SECRET not in json.dumps(record)
    assert record["endpoints"][0]["rules"] == ["POST /model/*"]
    _, ref = baseline(store, asp(egress_containment=egress()))
    store.import_openshell_policy(ref, WITH_CREDENTIALS)
    dump = "\n".join(store._db.iterdump())  # noqa: SLF001
    assert "bedrock.us-east-1.amazonaws.com" in dump
    assert SECRET not in dump


# -------------------------------------------------------------------- store


def test_the_newest_import_is_the_agents_policy_and_shows_its_age(store):
    _, ref = baseline(store, asp(egress_containment=egress()))
    assert store.guardrail_detail(ref)["openshell_policy"] is None
    first = store.import_openshell_policy(ref, fixture("base.policy-only.yaml"))
    assert (first["agent_ref"], first["source"], first["stale"], first["revision"]) == (ref, "import", False, None)
    assert "beyond_guardrail" not in first  # getGuardrail carries the comparison
    store.import_openshell_policy(ref, fixture("base.policy-full.json"))
    shown = store.guardrail_detail(ref)["openshell_policy"]
    assert shown["revision"] == 1 and shown["stale"] is False
    assert len(shown["endpoints"]) == 4
    # Past DR-184's longest stale window (two hours) the line dates it ("as of").
    store._db.execute(  # noqa: SLF001
        "UPDATE openshell_policies SET imported_at = '2020-01-01T00:00:00.000000Z'")
    assert store.guardrail_detail(ref)["openshell_policy"]["stale"] is True
    events = [e for e in store.guardrail_detail(ref)["events"] if e["action"] == "import_openshell_policy"]
    assert [e["detail"]["revision"] for e in events] == [1, None]


def test_a_failed_import_stores_nothing_and_keeps_the_policy_held(store):
    _, ref = baseline(store, asp(egress_containment=egress()))
    store.import_openshell_policy(ref, fixture("mcp.policy-only.yaml"))
    with pytest.raises(osp.PolicyImportError):
        store.import_openshell_policy(ref, fixture("missing-sandbox.stderr.txt"))
    assert store.guardrail_detail(ref)["openshell_policy"]["endpoints"][0]["host"] == "mcp.example.com"
    assert store._db.execute("SELECT count(*) FROM openshell_policies").fetchone()[0] == 1  # noqa: SLF001
    with pytest.raises(KeyError):
        store.import_openshell_policy("agt-nobody", fixture("mcp.policy-only.yaml"))


def test_an_import_changes_no_asp_baseline_or_guardrail_version(store):
    alignment, ref = baseline(store, asp(egress_containment=egress()))
    store.adopt_guardrail(alignment["alignment_version_id"])

    def snapshot():
        return [store._db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()  # noqa: SLF001
                for table in ("asps", "alignment_versions", "guardrail_versions", "guardrail_bindings")]

    before = [[tuple(row) for row in rows] for rows in snapshot()]
    store.import_openshell_policy(ref, fixture("provider-github.policy-only.yaml"))
    assert [[tuple(row) for row in rows] for rows in snapshot()] == before


def test_the_route_is_token_gated_and_refuses_a_file_that_isnt_a_policy(store, monkeypatch):
    from fastapi.testclient import TestClient

    from raildash import app as app_module

    _, ref = baseline(store, asp(egress_containment=egress()))
    monkeypatch.setattr(app_module, "store", store)
    client = TestClient(app_module.app)
    path = f"/api/guardrails/{ref}/openshell-policy"
    body = fixture("base.policy-only.yaml")
    assert client.post(path, content=body).status_code == 403
    headers = {"X-RailDash-Token": app_module.LOCAL_TOKEN}
    answer = client.post(path, content=body, headers=headers)
    assert answer.status_code == 201, answer.text
    assert [e["host"] for e in answer.json()["endpoints"]][:2] == ["*.example.com", "api.github.com"]
    refused = client.post(path, content=fixture("missing-sandbox.stderr.txt"), headers=headers)
    assert refused.status_code == 422
    assert "OpenShell's error output" in refused.json()["detail"]
    assert client.post(path, content=b"", headers=headers).status_code == 422
    assert client.post(path, content=b"#" * (osp.MAX_POLICY_BYTES + 1), headers=headers).status_code == 413
    assert client.post("/api/guardrails/agt-nobody/openshell-policy", content=body,
                       headers=headers).status_code == 404
    assert store._db.execute("SELECT count(*) FROM openshell_policies").fetchone()[0] == 1  # noqa: SLF001


# ----------------------------------------------------------------- proposal


SEED_POLICY = b"""
version: 1
network_policies:
  openai:
    endpoints: [{host: api.openai.com, port: 443, protocol: rest, access: read-write}]
  anthropic:
    endpoints: [{host: api.anthropic.com, port: 443, protocol: rest, enforcement: enforce, access: read-only}]
  registry:
    endpoints: [{host: registry.npmjs.org, port: 443}]
  content:
    endpoints:
      - {host: "*.githubusercontent.com", port: 443, protocol: rest, access: read-write}
      - {host: "*-api.example.com", port: 443}
  lab:
    endpoints: [{port: 8080, allowed_ips: [10.30.0.0/24]}]
"""


def _seeded(store, egress_value, policy=SEED_POLICY):
    alignment, bundle = _lock(store, v1_bundle(**DECLARED, egress_containment=egress_value))
    record = {**osp.parse_policy(policy), "imported_at": "2026-09-24T00:01:00Z", "source": "import"}
    return g.propose_guardrail(alignment, bundle, stored_requests(store), guardrail_version_id="grd-1",
                               version="g1", created_at="2026-09-24T00:02:00Z", openshell_policy=record)


def test_a_proposal_for_an_agent_openshell_contains_seeds_from_its_policy(store):
    """§4.4, golden: the policy's hosts join out_of_spec_calls.allowed_hosts
    (the wildcard kept, the forms DR-184 can't write listed instead), and
    api.anthropic.com, which the agent sent a body to but the policy allows
    only reads to, stays out of uploads and is a would-be violation."""
    proposal = _seeded(store, egress())
    rules = proposal["guardrail"]["rules"]
    assert g.guardrail_problems(proposal["guardrail"]) == []
    assert rules["out_of_spec_calls"]["allowed_hosts"] == [
        "*.githubusercontent.com", "api.anthropic.com", "api.openai.com", "mcp.example.com",
        "registry.npmjs.org"]
    # The declared seed is still only what the agent declared.
    assert rules["out_of_spec_calls"]["seeded_from_declared"]["hosts"] == ["api.openai.com", "mcp.example.com"]
    assert rules["uploads"]["allowed_hosts"] == ["api.openai.com", "host.openshell.internal"]
    assert proposal["openshell"] == {
        "revision": None,
        "digest": osp.parse_policy(SEED_POLICY)["digest"],
        "imported_at": "2026-09-24T00:01:00Z",
        "policy_source": None,
        "hosts": [{"host": "*.githubusercontent.com", "rules": ["content"]},
                  {"host": "api.anthropic.com", "rules": ["anthropic"]},
                  {"host": "api.openai.com", "rules": ["openai"]},
                  {"host": "registry.npmjs.org", "rules": ["registry"]}],
        "upload_hosts": ["api.openai.com"],
        "withheld_upload_hosts": ["api.anthropic.com"],
        "not_representable": [
            {"rule": "content", "endpoint": "*-api.example.com:443", "reason": osp.NOT_REPRESENTABLE_WILDCARD},
            {"rule": "lab", "endpoint": "any host in 10.30.0.0/24:8080", "reason": osp.NOT_REPRESENTABLE_HOSTLESS},
        ],
    }
    assert [(v["rule"], v["item"]) for v in proposal["would_be_violations"]] == [
        ("service_ports", "tcp/127.0.0.1/8443"),
        ("uploads", "api.anthropic.com"),
        ("out_of_spec_calls", "host.openshell.internal"),
        ("out_of_spec_calls", "exfil.attacker.net"),
        ("out_of_spec_calls", "(unknown host)"),
    ]
    assert proposal["empty_because"] == {}


def test_only_an_agent_openshell_contains_is_seeded(tmp_path):
    # For an agent nothing contains, or one contained otherwise, the
    # proposal with a policy held is exactly the one DR-184 makes without.
    record = {**osp.parse_policy(SEED_POLICY), "imported_at": "2026-09-24T00:01:00Z", "source": "import"}
    for level in ("open", "no_network"):
        with closing(Store(tmp_path / f"{level}.db")) as db:
            alignment, bundle = _lock(db, v1_bundle(**DECLARED, egress_containment=egress(level)))
            requests = stored_requests(db)
            plain = _propose(alignment, bundle, requests)
            seeded = g.propose_guardrail(alignment, bundle, requests, guardrail_version_id="grd-1", version="g1",
                                         created_at="2026-09-24T00:02:00Z", openshell_policy=record)
        assert seeded == plain, level
        assert "openshell" not in seeded


def test_the_stored_policy_seeds_the_panels_proposal(store):
    _, ref = baseline(store, asp(egress_containment=egress()))
    assert "openshell" not in store.guardrail_detail(ref)["proposal"]
    store.import_openshell_policy(ref, fixture("base.sandbox-get.json"))
    proposal = store.guardrail_detail(ref)["proposal"]
    assert proposal["openshell"]["revision"] == 1
    assert proposal["openshell"]["policy_source"] == "sandbox"
    assert {"*.example.com", "api.github.com", "raw.githubusercontent.com", "uploads.github.com"} <= set(
        proposal["guardrail"]["rules"]["out_of_spec_calls"]["allowed_hosts"])
    assert g.guardrail_problems(proposal["guardrail"]) == []


def test_an_inference_host_the_policy_allows_no_body_is_withheld_too(store):
    # The base URL's host is seeded into uploads like a body the agent sent;
    # the policy's refusal applies to it alike, so it is never both.
    policy = SEED_POLICY.replace(b"access: read-write}]\n  anthropic", b"access: read-only}]\n  anthropic")
    proposal = _seeded(store, egress(), policy)
    assert "api.openai.com" not in proposal["guardrail"]["rules"]["uploads"]["allowed_hosts"]
    assert proposal["openshell"]["withheld_upload_hosts"] == ["api.anthropic.com", "api.openai.com"]
    assert proposal["openshell"]["upload_hosts"] == []


# ------------------------------------------ beyond the guardrail (DR-257)


@pytest.mark.parametrize(("pattern", "allowed", "covered"), [
    ("api.github.com", ["api.github.com"], True),
    ("api.github.com", ["*.github.com"], True),
    ("github.com", ["*.github.com"], False),  # a wildcard never matches its own base
    ("*.github.com", ["api.github.com"], False),
    ("*.github.com", ["*.github.com"], True),
    ("*.api.github.com", ["*.github.com"], True),
    ("*.github.com", ["*.api.github.com"], False),
    ("*.xgithub.com", ["*.github.com"], False),
    ("api.github.com", [], False),
])
def test_a_policy_host_is_covered_only_by_a_pattern_at_or_above_it(pattern, allowed, covered):
    assert osp.pattern_covered(pattern, allowed) is covered


def test_beyond_the_guardrail_lists_what_the_policy_allows_and_the_hosts_dont(store):
    """Design §4.5's comparison, golden: one row per uncovered endpoint, as
    host:port with its rule; the endpoints that can't be compared are
    listed with why, never read as covered."""
    record = osp.parse_policy(SEED_POLICY)
    assert osp.beyond_guardrail(record, ["api.openai.com", "*.example.com", "*.githubusercontent.com"]) == [
        {"endpoint": "api.anthropic.com:443", "rule": "anthropic", "provider": None, "reason": None},
        {"endpoint": "*-api.example.com:443", "rule": "content", "provider": None,
         "reason": osp.NOT_REPRESENTABLE_WILDCARD},
        {"endpoint": "any host in 10.30.0.0/24:8080", "rule": "lab", "provider": None,
         "reason": osp.NOT_REPRESENTABLE_HOSTLESS},
        {"endpoint": "registry.npmjs.org:443", "rule": "registry", "provider": None, "reason": None},
    ]
    # A guardrail that names one subdomain doesn't cover the policy's wildcard.
    narrow = osp.beyond_guardrail(record, ["githubusercontent.com", "raw.githubusercontent.com"])
    assert "*.githubusercontent.com:443" in [row["endpoint"] for row in narrow]
    provider = osp.beyond_guardrail(osp.parse_policy(fixture("provider-github.policy-only.yaml")), [])
    assert {row["provider"] for row in provider if row["rule"].startswith("_provider_")} == {"fx_github"}


def test_the_panel_compares_the_policy_with_the_proposal_then_the_version_in_force(store):
    alignment, ref = baseline(store, asp(egress_containment=egress()))
    store.import_openshell_policy(ref, fixture("base.sandbox-get.json"))
    shown = store.guardrail_detail(ref)["openshell_policy"]
    # The proposal seeds every host the policy names (§4.4), so only what
    # DR-184 can't write is beyond it.
    assert all(row["reason"] is not None for row in shown["beyond_guardrail"])
    active = store.adopt_guardrail(alignment["alignment_version_id"])
    rules = json.loads(json.dumps(active["guardrail"]["rules"]))
    rules["out_of_spec_calls"]["allowed_hosts"] = [
        host for host in rules["out_of_spec_calls"]["allowed_hosts"] if host != "*.example.com"]
    store.edit_guardrail(active["guardrail"]["guardrail_version_id"], rules)
    detail = store.guardrail_detail(ref)
    beyond = [row for row in detail["openshell_policy"]["beyond_guardrail"] if row["reason"] is None]
    assert beyond == [{"endpoint": "*.example.com:443,8443", "rule": "example_wildcard", "provider": None,
                       "reason": None}]


# --------------------------------------------------- the collector (DR-249)

# What `railmon openshell` posts for the recorded sandbox: its policy as the
# collector strips it, and the first poll of its log (railmon's parser over
# the recorded `openshell logs` output, tests/fixtures there).
COLLECTOR_POLICY = fixture("collector-policy.json")
COLLECTOR_DENIALS = json.loads(fixture("collector-denials.json"))
SANDBOX = "fixture-agent"  # test_guardrail's v1 fixture's sandbox_name


def test_the_collectors_policy_shows_for_the_agent_its_sandbox_holds(store):
    _, ref = baseline(store, asp(egress_containment=egress()))
    answer = store.record_openshell_policy(SANDBOX, COLLECTOR_POLICY)
    assert (answer["revision"], answer["endpoints"]) == (1, 4)
    shown = store.guardrail_detail(ref)["openshell_policy"]
    assert (shown["source"], shown["revision"], shown["policy_source"]) == ("collector", 1, "sandbox")
    assert shown["digest"] == osp.parse_policy(fixture("base.policy-full.json"))["digest"]
    # The newest wins, whichever way it came.
    store.import_openshell_policy(ref, fixture("mcp.policy-only.yaml"))
    assert store.guardrail_detail(ref)["openshell_policy"]["source"] == "import"
    store.record_openshell_policy(SANDBOX, COLLECTOR_POLICY)
    assert store.guardrail_detail(ref)["openshell_policy"]["source"] == "collector"
    # Another sandbox's policy is not this agent's.
    store.record_openshell_policy("someone-else", fixture("global.policy-get-global.json"))
    assert store.guardrail_detail(ref)["openshell_policy"]["sandbox"] == "fx-base"
    with pytest.raises(osp.PolicyImportError, match="sandbox name"):
        store.record_openshell_policy("bad name", COLLECTOR_POLICY)
    with pytest.raises(osp.PolicyImportError):
        store.record_openshell_policy(SANDBOX, b'{"active_version": 2}')


def test_blocked_by_openshell_groups_the_denials_and_shows_the_partial_span(store):
    _, ref = baseline(store, asp(egress_containment=egress()))
    assert store.guardrail_detail(ref)["openshell_denials"] is None
    # Stamped now, so they fall inside the 24 h shown.
    body = json.loads(json.dumps(COLLECTOR_DENIALS))
    now = store._receive_time()  # noqa: SLF001
    for denial in body["denials"]:
        denial["at"] = now
    body["partial"]["to"] = now
    answer = store.record_openshell_denials(SANDBOX, body)
    assert (answer["stored"], answer["duplicates"], answer["partial"]) == (3, 0, True)
    # The overlapping next poll posts the same lines again: stored once.
    again = store.record_openshell_denials(SANDBOX, {"denials": body["denials"], "partial": None})
    assert (again["stored"], again["duplicates"]) == (0, 3)
    shown = store.guardrail_detail(ref)["openshell_denials"]
    assert shown["partial"] == [{"from": None, "to": now, "reasons": ["first_poll"]}]
    groups = {(grp["host"], grp["port"], grp["binary"]): grp for grp in shown["groups"]}
    assert set(groups) == {("api.github.com", 443, None), ("example.org", 443, "/usr/local/bin/python3.13"),
                           ("169.254.169.254", 80, "/usr/local/bin/python3.13")}
    l7 = groups[("api.github.com", 443, None)]
    assert l7["requests"] == ["POST /markdown"] and l7["count"] == 1
    assert l7["reasons"] == ["L7_REQUEST deny POST api.github.com:443/markdown reason=POST /markdown not permitted by policy"]
    # Against the proposal's hosts (the fixture declares none), all three
    # are outside the guardrail.
    assert all(grp["outside_guardrail"] is True for grp in shown["groups"])


def test_a_denial_changes_no_guardrail_state(store):
    alignment, ref = baseline(store, asp(egress_containment=egress()))
    store.adopt_guardrail(alignment["alignment_version_id"])
    before = store.guardrail_detail(ref)
    body = json.loads(json.dumps(COLLECTOR_DENIALS))
    now = store._receive_time()  # noqa: SLF001
    for denial in body["denials"]:
        denial["at"] = now
    store.record_openshell_denials(SANDBOX, body)
    after = store.guardrail_detail(ref)
    assert (after["state"], after["rules"], after["rows"]) == (before["state"], before["rules"], before["rows"])
    assert after["openshell_denials"]["groups"]



# ------------------------------------- a request OpenShell blocked (DR-261)

def _blocked_post(path: str = "/markdown", status: int = 403) -> dict:
    """The agent's POST to api.github.com as the collector captures it when
    OpenShell's supervisor refuses it at L7: answered 403."""
    row = request("api.github.com")
    row["path"], row["status_code"] = path, status
    return row


def _l7_denial(row: dict, *, at: str | None = None, path: str = "/markdown") -> dict:
    return {"denials": [{
        "at": at or row["timestamp"], "hash": f"{abs(hash((row['interaction_id'], path))):032x}"[:32],
        "kind": "http", "host": "api.github.com", "port": 443, "method": "POST", "path": path,
        "binary": None, "policy": "github_api",
        "reason": f"L7_REQUEST deny POST api.github.com:443{path} reason=POST {path} not permitted by policy"}],
        "partial": None}


def _adopted_in_sandbox(store, *, collector: bool = True) -> str:
    alignment, ref = baseline(store, asp(egress_containment=egress()))
    store.adopt_guardrail(alignment["alignment_version_id"])
    if collector:
        store.record_openshell_policy(SANDBOX, COLLECTOR_POLICY)
    return ref


def _uploads(store, ref: str) -> list[str]:
    return [row["item"] for row in store.guardrail_detail(ref)["rows"] if row["rule"] == "uploads"]


def test_a_request_openshell_denied_after_its_capture_isnt_judged(store):
    ref = _adopted_in_sandbox(store)
    before = store.guardrail_detail(ref)
    row = _blocked_post()
    send(store, row)
    detail = store.guardrail_detail(ref)
    assert (detail["state"], detail["rows"]) == (before["state"], before["rows"])
    assert detail["openshell_held"]["count"] == 1
    # The collector's next poll carries OpenShell's denial of it: dropped.
    store.record_openshell_denials(SANDBOX, _l7_denial(row))
    detail = store.guardrail_detail(ref)
    assert detail["openshell_held"] is None
    assert (detail["state"], detail["rows"]) == (before["state"], before["rows"])
    assert detail["openshell_denials"]["groups"][0]["requests"] == ["POST /markdown"]


def test_a_request_openshell_denied_before_its_capture_arrived_isnt_judged(store):
    ref = _adopted_in_sandbox(store)
    before = store.guardrail_detail(ref)
    row = _blocked_post()
    store.record_openshell_denials(SANDBOX, _l7_denial(row))
    send(store, row)
    detail = store.guardrail_detail(ref)
    assert detail["openshell_held"] is None
    assert (detail["state"], detail["rows"]) == (before["state"], before["rows"])


def test_a_403_openshell_didnt_deny_is_judged_once_the_hold_passes(store, monkeypatch):
    ref = _adopted_in_sandbox(store)
    row = _blocked_post()
    send(store, row)
    # A denial of another path, and one of this path a minute off, aren't it.
    store.record_openshell_denials(SANDBOX, _l7_denial(row, path="/other"))
    later = guardrail_store._instant(row["timestamp"]) + timedelta(minutes=1)
    store.record_openshell_denials(SANDBOX, _l7_denial(row, at=store._receive_time(later)))  # noqa: SLF001
    assert store.guardrail_detail(ref)["openshell_held"]["count"] == 1
    monkeypatch.setattr(guardrail_store, "OPENSHELL_HOLD", timedelta(0))
    # Any later ingest judges it, here the next ASP: the server answered
    # 403 itself, so the body went out.
    load(store, asp(egress_containment=egress()))
    detail = store.guardrail_detail(ref)
    assert detail["openshell_held"] is None and detail["state"] == g.STATE_VIOLATED
    assert _uploads(store, ref) == ["api.github.com"]
    assert store.guardrail_detail(ref)["openshell_held"] is None


def test_a_quiet_agents_held_request_is_judged_on_the_collectors_heartbeat(store, monkeypatch):
    ref = _adopted_in_sandbox(store)
    send(store, _blocked_post())
    monkeypatch.setattr(guardrail_store, "OPENSHELL_HOLD", timedelta(0))
    store.record_heartbeat("collector", taps_attached=1, sent_at=store._receive_time())  # noqa: SLF001
    detail = store.guardrail_detail(ref)
    assert detail["openshell_held"] is None and _uploads(store, ref) == ["api.github.com"]

def test_one_denial_excuses_one_request(store, monkeypatch):
    """Two 403s for the same POST within the window and one denial: only
    one was OpenShell's; the other is judged once the hold passes."""
    ref = _adopted_in_sandbox(store)
    first, second = _blocked_post(), _blocked_post()
    second["timestamp"] = first["timestamp"]
    send(store, first, second)
    store.record_openshell_denials(SANDBOX, _l7_denial(first))
    assert store.guardrail_detail(ref)["openshell_held"]["count"] == 1
    assert _uploads(store, ref) == []
    monkeypatch.setattr(guardrail_store, "OPENSHELL_HOLD", timedelta(0))
    load(store, asp(egress_containment=egress()))
    assert _uploads(store, ref) == ["api.github.com"]


def test_a_request_held_when_the_guardrail_is_turned_off_is_never_judged(store, monkeypatch):
    ref = _adopted_in_sandbox(store)
    send(store, _blocked_post())
    store.turn_off_guardrail(ref)
    monkeypatch.setattr(guardrail_store, "OPENSHELL_HOLD", timedelta(0))
    load(store, asp(egress_containment=egress()))
    detail = store.guardrail_detail(ref)
    assert (detail["state"], detail["openshell_held"], _uploads(store, ref)) == (g.STATE_NO_GUARDRAIL, None, [])


def test_a_held_request_that_fails_to_judge_is_dropped_and_blocks_nothing(store, monkeypatch):
    ref = _adopted_in_sandbox(store)
    send(store, _blocked_post())
    monkeypatch.setattr(guardrail_store, "OPENSHELL_HOLD", timedelta(0))
    real = g.evaluate_request

    def fails_for_the_held_one(contract, interaction, *args, **kwargs):
        if interaction.get("status_code") == 403:
            raise RuntimeError("boom")
        return real(contract, interaction, *args, **kwargs)

    monkeypatch.setattr(g, "evaluate_request", fails_for_the_held_one)
    send(store, request("exfil.attacker.net"))
    detail = store.guardrail_detail(ref)
    # The held one failed and is gone; the batch's own request was judged.
    assert detail["openshell_held"] is None and _uploads(store, ref) == ["exfil.attacker.net"]
    monkeypatch.setattr(g, "evaluate_request", real)
    send(store, request("second.attacker.net"))
    assert sorted(_uploads(store, ref)) == ["exfil.attacker.net", "second.attacker.net"]

def test_without_the_collector_or_without_a_403_a_request_is_judged_at_once(store):
    ref = _adopted_in_sandbox(store, collector=False)
    send(store, _blocked_post())
    detail = store.guardrail_detail(ref)
    assert detail["openshell_held"] is None and _uploads(store, ref) == ["api.github.com"]


def test_a_request_the_server_answered_is_judged_at_once_with_the_collector(store):
    ref = _adopted_in_sandbox(store)
    send(store, _blocked_post(status=201))
    detail = store.guardrail_detail(ref)
    assert detail["openshell_held"] is None and _uploads(store, ref) == ["api.github.com"]

def test_old_denials_leave_the_view_and_then_the_database(store):
    _, ref = baseline(store, asp(egress_containment=egress()))
    store.record_openshell_denials(SANDBOX, {"denials": [
        {"at": "2020-01-01T00:00:00Z", "hash": "a" * 32, "kind": "net", "host": "old.example.com"}], "partial": None})
    # Older than the retention week: pruned in the same post.
    assert store._db.execute("SELECT count(*) FROM openshell_denials").fetchone()[0] == 0  # noqa: SLF001
    assert store.guardrail_detail(ref)["openshell_denials"] is None


@pytest.mark.parametrize(("body", "message"), [
    ([], "the body must be"),
    ({"denials": [], "extra": 1}, "the body must be"),
    ({"denials": [{"at": "2026-10-24T00:00:00Z", "hash": "a" * 32, "kind": "dns"}]}, "kind"),
    ({"denials": [{"at": "2026-10-24T00:00:00Z", "hash": "XYZ", "kind": "net"}]}, "hash"),
    ({"denials": [{"at": "yesterday", "hash": "a" * 32, "kind": "net"}]}, "date-time"),
    ({"denials": [{"at": "2026-10-24T00:00:00", "hash": "a" * 32, "kind": "net"}]}, "time zone"),
    ({"denials": [{"at": "2026-10-24T00:00:00Z", "hash": "a" * 32, "kind": "net", "port": 0}]}, "TCP port"),
    ({"denials": [{"at": "2026-10-24T00:00:00Z", "hash": "a" * 32, "kind": "net", "host": "x" * 254}]}, "at most 253"),
    ({"denials": [{"at": "2026-10-24T00:00:00Z", "hash": "a" * 32, "kind": "net", "token": "x"}]}, "unknown fields"),
    ({"denials": [], "partial": {"to": "2026-10-24T00:00:00Z", "reasons": ["bored"]}}, "partial.reasons"),
    ({"denials": [], "partial": {"to": "2026-10-24T00:00:00Z", "reasons": []}}, "partial.reasons"),
])
def test_a_denials_post_that_isnt_one_is_refused(body, message):
    with pytest.raises(osp.PolicyImportError, match=message):
        osp.parse_denials(body)


def test_the_collector_routes_are_token_gated(store, monkeypatch):
    from fastapi.testclient import TestClient

    from raildash import app as app_module

    baseline(store, asp(egress_containment=egress()))
    monkeypatch.setattr(app_module, "store", store)
    client = TestClient(app_module.app)
    headers = {"X-RailDash-Token": app_module.LOCAL_TOKEN}
    policy = f"/v1/openshell/sandboxes/{SANDBOX}/policy"
    denials = f"/v1/openshell/sandboxes/{SANDBOX}/denials"
    assert client.post(policy, content=COLLECTOR_POLICY).status_code == 403
    assert client.post(denials, json=COLLECTOR_DENIALS).status_code == 403
    assert client.post(policy, content=COLLECTOR_POLICY, headers=headers).status_code == 201
    answer = client.post(denials, json=COLLECTOR_DENIALS, headers=headers)
    assert answer.status_code == 201 and answer.json()["stored"] == 3
    assert client.post(denials, content=json.dumps(COLLECTOR_DENIALS), headers=headers).status_code == 415
    assert client.post(denials, json={"denials": "x"}, headers=headers).status_code == 422
    assert client.post("/v1/openshell/sandboxes/bad%20name/policy", content=COLLECTOR_POLICY,
                       headers=headers).status_code == 422
    assert client.post(policy, content=b'{"version": 1}', headers=headers).status_code == 422


def test_only_the_newest_collector_policies_are_kept(store):
    from raildash import guardrail_store

    for _ in range(guardrail_store.OPENSHELL_POLICIES_KEPT + 5):
        store.record_openshell_policy(SANDBOX, COLLECTOR_POLICY)
    count = store._db.execute("SELECT count(*) FROM openshell_sandbox_policies").fetchone()[0]  # noqa: SLF001
    assert count == guardrail_store.OPENSHELL_POLICIES_KEPT
