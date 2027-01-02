from __future__ import annotations

import ast
import copy
import json
import os
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import ValidationError

from raildash.asp_spelling import SPELLING_VERSION
from raildash.asp import (
    DEFAULT_DRIFT_PAGE_SIZE,
    DEPLOYMENT_KEYS,
    DYNAMIC_ATTRIBUTES,
    MAX_ASP_BUNDLE_BYTES,
    MAX_DRIFT_CHANGES,
    MAX_DRIFT_PAGE_SIZE,
    MAX_DRIFT_RESULT_BYTES,
    SCHEMA,
    V1_WINDOW_IGNORE_WHEN_PRESENT,
    V1_WINDOW_LISTS,
    BundleValidationError,
    IdentityRequiredError,
    alignment_problems,
    bundle_digest,
    bundle_problems,
    compare_alignment,
    contract_change,
    parse_bundle,
    resolve_identity,
    generated_name_template,
    mkdtemp_families,
)

FIXTURES = Path(__file__).parent / "fixtures"
SCHEMAS = Path(__file__).parents[1] / "raildash" / "schemas"
BASELINE_RAW = (FIXTURES / "evidence-bundle-v1.json").read_bytes()


def bundle() -> dict:
    return copy.deepcopy(parse_bundle(BASELINE_RAW))


def raw(value: dict, *, sort_keys: bool = True, indent: int | None = None) -> bytes:
    return json.dumps(value, sort_keys=sort_keys, indent=indent, ensure_ascii=False).encode()


def alignment(
    baseline_raw: bytes = BASELINE_RAW,
    *,
    identity: dict | None = None,
    rule_pack_version: int = 1,
) -> dict:
    baseline = parse_bundle(baseline_raw)
    return {
        "alignment_contract_version": 1,
        "alignment_version_id": "aspver-fixture-v1",
        "version": "v1.0",
        "locked_at": "2026-09-24T00:01:00Z",
        "agent_identity": identity or resolve_identity(baseline),
        "contract": {
            "bundle_version": baseline["bundle_version"],
            "rule_pack_version": rule_pack_version,
        },
        "asp": {"asp_id": "asp-fixture-001", "digest": bundle_digest(baseline_raw)},
    }


def validate(schema_name: str, value: dict) -> None:
    schema = json.loads((SCHEMAS / schema_name).read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(value)


def test_real_railmon_fixture_passes_the_vendored_schema_and_runtime_validator():
    parsed = parse_bundle(BASELINE_RAW)
    validate("evidence-bundle-v1.schema.json", parsed)
    assert parsed["attributes"]["deployment"]["value"] == {
        "RAIL_DEPLOYMENT": "payments-agent",
        "RAIL_NAMESPACE": "production",
    }


def _railmon_schema(name: str) -> Path | None:
    """RailMon's copy of a schema, if a RailMon checkout is reachable.

    `$RAILMON_SCHEMAS_DIR` if set (CI checks RailMon's `schemas/` out and
    points this at it), and only that. Otherwise a sibling checkout -- the workspace's
    `repo/datrail/{railmon,raildash}` layout -- at `../railmon`; and
    dev-toolkits' flat clone under `$RAIL_WORKSPACE_HOME/railmon`.
    """
    schemas_dir = os.environ.get("RAILMON_SCHEMAS_DIR")
    if schemas_dir:
        # Explicit, so no fallback: a wrong path must not quietly compare
        # against some other, possibly stale, checkout instead.
        path = Path(schemas_dir) / name
        return path if path.is_file() else None
    repo_root = Path(__file__).resolve().parents[1]
    candidates = [repo_root.parent / "railmon" / "schemas" / name]
    workspace_home = os.environ.get("RAIL_WORKSPACE_HOME")
    if workspace_home:
        candidates.append(Path(workspace_home) / "railmon" / "schemas" / name)
    return next((path for path in candidates if path.is_file()), None)


def _running_in_ci() -> bool:
    return os.environ.get("CI", "").strip().lower() in {"1", "true", "yes"}


@pytest.mark.parametrize(
    "name", ["evidence-bundle-v1.schema.json", "evidence-bundle-v2.schema.json", "attribute-groups.json"]
)
def test_vendored_schema_is_byte_for_byte_identical_to_railmon(name: str):
    railmon_schema = _railmon_schema(name)
    if railmon_schema is None:
        message = (
            f"no RailMon schemas found ($RAILMON_SCHEMAS_DIR if set, otherwise "
            f"../railmon/schemas and $RAIL_WORKSPACE_HOME/railmon/schemas) -- "
            f"can't check {name} for drift"
        )
        # A skip is fine on a laptop with only this repo cloned; in CI it
        # would hide the one check that ties this copy to its producer, so
        # there it is a failure of the CI setup, not a reason to pass.
        if _running_in_ci():
            pytest.fail(message + "; CI must check RailMon out and set RAILMON_SCHEMAS_DIR")
        pytest.skip(message)
    vendored = SCHEMAS / name
    if vendored.read_bytes() != railmon_schema.read_bytes() and name in _AHEAD_OF_RAILMON:
        # DR-367: RailDash takes `rule_pack_compatible_from` before
        # RailMon's master sends it, since
        # RailMon's image job runs RailDash's master (as DR-366 did for
        # `redaction_version`). Until RailMon's schema has it too, the
        # copies agree once it is dropped. Remove this branch when
        # railmon's DR-367 PR merges.
        ours = json.loads(vendored.read_text())
        for field in _AHEAD_OF_RAILMON_FIELDS:
            assert ours["properties"].pop(field, None) is not None
        assert ours == json.loads(railmon_schema.read_text()), (
            f"raildash/schemas/{name} has drifted from RailMon's copy "
            f"({railmon_schema}) beyond DR-367's rule-pack field"
        )
        return
    assert vendored.read_bytes() == railmon_schema.read_bytes(), (
        f"raildash/schemas/{name} has drifted from RailMon's copy "
        f"({railmon_schema}) -- re-vendor it byte-for-byte"
    )


#: Schemas RailDash takes a field of before RailMon's master writes it (DR-367).
_AHEAD_OF_RAILMON = frozenset({"evidence-bundle-v1.schema.json", "evidence-bundle-v2.schema.json"})
_AHEAD_OF_RAILMON_FIELDS = ("rule_pack_compatible_from",)


@pytest.mark.parametrize("version", [1, 2])
def test_a_bundle_may_name_its_redaction_version(version: int):
    # DR-366: RailMon writes asp_redaction.REDACTION_VERSION beside
    # rule_pack_version. Optional, an integer of at least 1.
    name = f"evidence-bundle-v{version}.schema.json"
    bundle = _v2_bundle() if version == 2 else parse_bundle(BASELINE_RAW)
    validate(name, {**bundle, "redaction_version": 1})
    validate(name, bundle)
    for bad in (0, "1", 1.5):
        with pytest.raises(ValidationError):
            validate(name, {**bundle, "redaction_version": bad})
    # And ingest takes it.
    parsed = parse_bundle(json.dumps({**bundle, "redaction_version": 1}).encode())
    assert parsed["redaction_version"] == 1


def test_deployment_keys_match_the_schemas_closed_set():
    # DEPLOYMENT_ENV_KEYS/DEPLOYMENT_COMPOSE_KEYS name the same four keys the
    # vendored schema's deployment_value $def closes over. Nothing else ties
    # the two together now that the schema enforces the closed set directly.
    assert set(DEPLOYMENT_KEYS) == set(SCHEMA["$defs"]["deployment_value"]["properties"])


def test_duplicate_attestation_id_is_rejected():
    # uniqueItems checks whole-item equality, not one field, so two
    # attestations sharing an id (everything else differing) is a rule only
    # code can enforce — the schema alone would accept it.
    changed = bundle()
    changed["attestations"] = [
        {
            "id": "att-1",
            "root": "sha256:aaaa",
            "claim": "cosign-verified",
            "subject": "sha256:aaaa",
            "verified_at": "2026-09-24T00:00:00Z",
            "verifier_version": "cosign/2.4.0",
        },
        {
            "id": "att-1",
            "root": "sha256:bbbb",
            "claim": "cosign-verified",
            "subject": "sha256:bbbb",
            "verified_at": "2026-09-24T00:00:01Z",
            "verifier_version": "cosign/2.4.0",
        },
    ]
    problems = bundle_problems(changed)
    assert any("duplicate attestation id" in p for p in problems), problems


@pytest.mark.parametrize("bad_attributes", [["not", "a", "dict"], "oops", True])
def test_a_wrong_typed_attributes_field_is_reported_not_a_crash(bad_attributes):
    # _semantic_problems used to reach `.items()`/`.get(...)` on whatever
    # `attributes` or `attestations` held without checking its type first —
    # a truthy non-dict/non-list value raised instead of being reported.
    changed = bundle()
    changed["attributes"] = bad_attributes
    problems = bundle_problems(changed)
    assert any("attributes" in p for p in problems), problems


def test_a_non_list_attestations_field_is_reported_not_a_crash():
    changed = bundle()
    changed["attestations"] = 42
    problems = bundle_problems(changed)
    assert any("attestations" in p for p in problems), problems


def test_schema_and_runtime_both_restrict_windows_to_the_runtime_source():
    changed = bundle()
    changed["inputs_attempted"]["manifest"]["window_seconds"] = 60
    with pytest.raises(ValidationError):
        validate("evidence-bundle-v1.schema.json", changed)
    with pytest.raises(BundleValidationError, match="window_seconds"):
        parse_bundle(raw(changed))


@pytest.mark.parametrize(
    ("mutation", "problem"),
    [
        # 2 is now a supported version (DR-109 M1), so a v1-shaped bundle
        # claiming it fails v2's schema instead -- an unsupported version
        # number is the case that stays a clean "bundle_version" refusal.
        (lambda item: item.update(bundle_version=3), "bundle_version"),
        (lambda item: item["inputs_attempted"].pop("repo"), "repo"),
        (
            lambda item: item["attributes"]["deployment"]["value"].update(
                unexpected="value"
            ),
            "unexpected",
        ),
        (
            lambda item: item["attributes"]["approval_policy"].pop("reason"),
            "reason",
        ),
        (
            lambda item: item["attributes"]["declared_destinations"].update(
                method=7
            ),
            "method",
        ),
        (
            lambda item: item["inputs_attempted"]["manifest"].update(
                window_seconds=60
            ),
            "window_seconds",
        ),
        (lambda item: item.update(collected_at="2026-09-24T01:00:00+01:00"), "UTC"),
    ],
)
def test_malformed_bundles_fail_closed(mutation, problem):
    changed = bundle()
    mutation(changed)
    with pytest.raises(BundleValidationError, match=problem):
        parse_bundle(raw(changed))


def test_digest_is_over_exact_received_bytes_not_parsed_json():
    compact = raw(bundle(), sort_keys=True)
    pretty = raw(bundle(), sort_keys=False, indent=2)
    assert json.loads(compact) == json.loads(pretty)
    assert bundle_digest(compact) != bundle_digest(pretty)


def test_identity_precedence_is_environment_then_host_scoped_compose():
    value = bundle()
    value["attributes"]["deployment"]["value"].update(
        {
            "com.docker.compose.project": "ignored-project",
            "com.docker.compose.service": "ignored-service",
        }
    )
    assert resolve_identity(value) == {
        "kind": "deployment_environment",
        "value": {"deployment": "payments-agent", "namespace": "production"},
    }

    del value["attributes"]["deployment"]["value"]["RAIL_NAMESPACE"]
    assert resolve_identity(value) == {
        "kind": "deployment_compose",
        "value": {
            "host_id": "fixture-host",
            "project": "ignored-project",
            "service": "ignored-service",
        },
    }


def test_unkeyed_or_half_keyed_bundle_requires_explicit_local_agent_key():
    value = bundle()
    value["attributes"]["deployment"]["value"] = {
        "RAIL_DEPLOYMENT": "half-only"
    }
    with pytest.raises(IdentityRequiredError, match="requires"):
        resolve_identity(value)
    assert resolve_identity(value, "developer-agent") == {
        "kind": "local_agent_key",
        "value": "developer-agent",
    }
    with pytest.raises(IdentityRequiredError, match="whitespace"):
        resolve_identity(value, " developer-agent ")


def test_an_explicit_agent_key_wins_over_deployment_only_in_a_multi_agent_sandbox():
    """DR-243: a v1 bundle carrying both a deployment identity and an
    explicit non-default key files under the key only when its sandbox is
    multi-agent; single-agent precedence is unchanged."""
    value = bundle()
    deployment = {"kind": "deployment_environment",
                  "value": {"deployment": "payments-agent", "namespace": "production"}}
    assert resolve_identity(value, "planner") == deployment
    assert resolve_identity(value, "planner", multi_agent=True) == {
        "kind": "local_agent_key",
        "value": "planner",
    }
    # The reserved key and no key never override it.
    assert resolve_identity(value, "default", multi_agent=True) == deployment
    assert resolve_identity(value, None, multi_agent=True) == deployment
    # A v2 collection's identity is never a caller's key.
    assert resolve_identity(_v2_bundle(), "planner", multi_agent=True)["kind"] != "local_agent_key"


def test_local_agent_key_is_enforced_end_to_end_for_unkeyed_copies():
    baseline = bundle()
    current = bundle()
    baseline["attributes"]["deployment"]["value"] = {
        "RAIL_DEPLOYMENT": "half-only"
    }
    current["attributes"]["deployment"]["value"] = {
        "RAIL_DEPLOYMENT": "half-only"
    }
    baseline_raw = raw(baseline)

    active = alignment(
        baseline_raw,
        identity={"kind": "local_agent_key", "value": "developer-agent"},
    )
    result = compare_alignment(
        active,
        baseline_raw,
        raw(current),
        current_agent_key="developer-agent",
    )
    assert result["comparable"] is True
    assert result["has_drift"] is False

    mismatch = compare_alignment(
        active,
        baseline_raw,
        raw(current),
        current_agent_key="different-agent",
    )
    assert mismatch["comparable"] is False
    assert mismatch["reason"] == "IDENTITY_MISMATCH"


def test_exact_replay_is_aligned_after_copy_identity_fields_change():
    current = bundle()
    current.update(
        bundle_id="bnd-fixture-002",
        collected_at="2026-09-24T00:05:00Z",
        host_id="fixture-host-2",
        sandbox_name="fixture-agent-2",
    )
    current["attributes"]["container_identity"]["value"] = {
        "host_id": "fixture-host-2",
        "sandbox_name": "fixture-agent-2",
    }
    result = compare_alignment(alignment(), BASELINE_RAW, raw(current))
    validate("drift-result-v3.schema.json", result)
    assert result == {
        "drift_contract_version": 3,
        "spelling_version": SPELLING_VERSION,
        "comparable": True,
        "has_drift": False,
        "reason": None,
        "change_count": 0,
        "changes": [],
        "truncated": False,
    }


def test_container_identity_qualifier_change_is_still_drift():
    current = bundle()
    current["attributes"]["container_identity"]["method"] = "new-collector"
    result = compare_alignment(alignment(), BASELINE_RAW, raw(current))
    assert result["comparable"] is True
    assert result["has_drift"] is True
    assert result["changes"] == [
        {
            "type": "ATTRIBUTE_CHANGED",
            "name": "container_identity",
            "fields": ["method"],
        }
    ]


def test_attribute_qualifiers_and_sources_produce_stable_redacted_changes():
    current = bundle()
    current["attributes"]["tool_names"] = {
        "value": ["shell.run", "s3.object.get"],
        "status": "PARTIAL",
        "reason": "GATEWAY_MANAGED",
        "tier": "observed",
        "authored_by": "none",
        "method": "AgentSight window",
        "note": current["attributes"]["tool_names"]["note"],
    }
    current["inputs_attempted"]["runtime"]["window_seconds"] = 300
    result = compare_alignment(alignment(), BASELINE_RAW, raw(current))

    assert result["has_drift"] is True
    assert result["changes"] == [
        {
            "type": "ATTRIBUTE_CHANGED",
            "name": "tool_names",
            "fields": ["value", "status", "reason", "authored_by", "method"],
        },
    ]
    serialized = json.dumps(result)
    assert "shell.run" not in serialized
    assert "s3.object.get" not in serialized


def test_a_longer_window_alone_is_not_drift():
    # DR-296: RailMon's runtime window grows on every scan while the agent
    # runs; how long it watched is not something the agent did.
    current = bundle()
    current["inputs_attempted"]["runtime"]["window_seconds"] = 86_400
    result = compare_alignment(alignment(), BASELINE_RAW, raw(current))
    assert result["has_drift"] is False
    assert result["changes"] == []


def test_a_source_that_changed_lists_its_fields_but_not_the_window():
    current = bundle()
    current["inputs_attempted"]["runtime"].update(
        reached=False, reason="NO_SOURCE_ACCESS", window_seconds=600
    )
    result = compare_alignment(alignment(), BASELINE_RAW, raw(current))
    assert result["changes"] == [
        {"type": "SOURCE_CHANGED", "name": "runtime", "fields": ["reached", "reason"]}
    ]


def test_a_v2_window_that_appears_or_grows_is_not_drift():
    # RailMon's rollout: the baseline has no window, a later scan has one.
    baseline = _v2_bundle()
    for scope in (baseline["sandbox"], baseline["agents"][0]):
        scope["inputs_attempted"] = copy.deepcopy(scope["inputs_attempted"])
        scope["inputs_attempted"]["runtime"].pop("window_seconds", None)
    current = copy.deepcopy(baseline)
    for seconds in (60, 86_400):
        for scope in (current["sandbox"], current["agents"][0]):
            scope["inputs_attempted"]["runtime"]["window_seconds"] = seconds
        assert _window_drift(baseline, current) == []
    current["agents"][0]["inputs_attempted"]["runtime"].update(reached=False, reason="NO_SOURCE_ACCESS")
    assert _window_drift(baseline, current) == [
        ("executor", "SOURCE_CHANGED", "runtime", ["reached", "reason"])
    ]


def test_attribute_and_attestation_add_remove_change_are_sorted():
    baseline = bundle()
    baseline["attestations"] = [
        {
            "id": "att-2",
            "root": "sigstore/fulcio",
            "claim": "image_provenance",
            "subject": "sha256:redacted",
            "verified_at": "2026-09-24T00:00:00Z",
            "verifier_version": "cosign/2.4.1",
        }
    ]
    baseline["attributes"]["old_attribute"] = {
        "value": True,
        "status": "ANSWERED",
        "tier": "observed",
        "authored_by": "none",
    }
    baseline_raw = raw(baseline)
    current = copy.deepcopy(baseline)
    del current["attributes"]["old_attribute"]
    current["attributes"]["new_attribute"] = {
        "value": False,
        "status": "ANSWERED",
        "tier": "observed",
        "authored_by": "none",
    }
    current["attestations"][0]["verifier_version"] = "cosign/2.5.0"
    current["attestations"].append(
        {
            "id": "att-1",
            "root": "customer/root",
            "claim": "agent_release",
            "subject": "release-1",
            "verified_at": "2026-09-24T00:02:00Z",
            "verifier_version": "verifier/1",
        }
    )
    result = compare_alignment(alignment(baseline_raw), baseline_raw, raw(current))
    assert result["changes"] == [
        {"type": "ATTRIBUTE_REMOVED", "name": "old_attribute", "fields": []},
        {"type": "ATTRIBUTE_ADDED", "name": "new_attribute", "fields": []},
        {"type": "ATTESTATION_ADDED", "name": "att-1", "fields": []},
        {
            "type": "ATTESTATION_CHANGED",
            "name": "att-2",
            "fields": ["verifier_version"],
        },
    ]


def test_key_order_and_formatting_do_not_create_drift_after_integrity_gate():
    current = bundle()
    current = dict(reversed(list(current.items())))
    result = compare_alignment(
        alignment(), BASELINE_RAW, raw(current, sort_keys=False, indent=4)
    )
    assert result["comparable"] is True
    assert result["has_drift"] is False


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("integrity", "ALIGNMENT_INTEGRITY_FAILED"),
        ("invalid", "INVALID_BUNDLE"),
        ("contract", "CONTRACT_MISMATCH"),
        ("identity", "IDENTITY_MISMATCH"),
    ],
)
def test_compatibility_gate_never_turns_failure_into_no_drift(change, reason):
    active = alignment()
    baseline_raw = BASELINE_RAW
    current = bundle()
    if change == "integrity":
        baseline_raw += b"\n"
    elif change == "invalid":
        current["attributes"]["tool_names"]["status"] = "UNKNOWN"
    elif change == "contract":
        current["rule_pack_version"] = 2
    else:
        current["attributes"]["deployment"]["value"]["RAIL_NAMESPACE"] = "staging"
    result = compare_alignment(active, baseline_raw, raw(current))
    assert result["comparable"] is False
    assert result["has_drift"] is None
    assert result["reason"] == reason


PSEUDONYMS = {"mode": "policy", "policy_version": "4964fc581ae4"}
OWN_POLICY = {"mode": "policy", "policy_version": "0a1b2c3d4e5f"}
NO_POLICY = {"mode": "none"}


def _stating(value: dict, statement: dict | None, home: str) -> dict:
    """`value` as RailMon writes it under one sanitization policy (DR-345)."""
    attributes = (value["sandbox"] if "sandbox" in value else value)["attributes"]
    if statement is not None:
        attributes["sanitization"] = {
            "value": statement, "status": "ANSWERED", "tier": "declared", "authored_by": "platform",
        }
    attributes["mounts"] = {
        "value": [home], "status": "ANSWERED", "tier": "observed", "authored_by": "platform",
    }
    return value


@pytest.mark.parametrize("make", [bundle, lambda: _v2_bundle()], ids=["v1", "v2"])
@pytest.mark.parametrize(
    ("before", "after"),
    [
        (PSEUDONYMS, NO_POLICY),
        (NO_POLICY, PSEUDONYMS),
        (PSEUDONYMS, OWN_POLICY),
        (None, PSEUDONYMS),
        (PSEUDONYMS, None),
    ],
)
def test_another_sanitization_policy_is_not_the_agents_drift(make, before, after):
    baseline = raw(_stating(make(), before, "/home/alice/work"))
    current = _stating(make(), after, "/home/[pseudonym:path-user:0123456789abcdef]/work")
    result = compare_alignment(alignment(baseline), baseline, raw(current))
    validate(f"drift-result-v{result['drift_contract_version']}.schema.json", result)
    assert (result["comparable"], result["has_drift"], result["reason"]) == (False, None, "CONTRACT_MISMATCH")


@pytest.mark.parametrize("statement", [PSEUDONYMS, NO_POLICY, None])
def test_under_one_sanitization_policy_a_change_is_drift(statement):
    baseline = raw(_stating(bundle(), statement, "/home/a"))
    same = compare_alignment(alignment(baseline), baseline, baseline)
    assert (same["comparable"], same["has_drift"]) == (True, False)
    moved = compare_alignment(
        alignment(baseline), baseline, raw(_stating(bundle(), statement, "/home/b")))
    assert [change["name"] for change in moved["changes"]] == ["mounts"]


@pytest.mark.parametrize(
    ("statement", "pack", "compatible_from", "expected"),
    [
        (PSEUDONYMS, 0, None, None),
        (NO_POLICY, 0, None, "sanitization"),
        (NO_POLICY, 1, 0, "sanitization"),
        (PSEUDONYMS, 1, 0, None),
        (PSEUDONYMS, 1, 1, "rule_pack"),
        (NO_POLICY, 1, None, "rule_pack"),
        (NO_POLICY, -1, None, "rule_pack"),
    ],
)
def test_a_contract_mismatch_names_its_cause(statement, pack, compatible_from, expected):
    # `pack` and `compatible_from` are relative to the baseline's pack.
    base = 20

    def at(statement, pack, compatible_from=None):
        value = _stating(bundle(), statement, "/home/a")
        value["rule_pack_version"] = base + pack
        if compatible_from is not None:
            value["rule_pack_compatible_from"] = base + compatible_from
        return raw(value)

    baseline, current = at(PSEUDONYMS, 0), at(statement, pack, compatible_from)
    assert contract_change(baseline, current) == expected
    result = compare_alignment(alignment(baseline, rule_pack_version=base), baseline, current)
    assert (result["reason"] == "CONTRACT_MISMATCH") == (expected is not None)


def test_a_contract_mismatch_between_bundle_versions_or_unreadable_bundles():
    assert contract_change(raw(bundle()), raw(_v2_bundle())) == "bundle_version"
    assert contract_change(raw(bundle()), b"{}") is None


def test_a_sandbox_scan_that_failed_is_not_another_sanitization_policy():
    # Its scope has no attribute at all, the statement included.
    baseline_value = _stating(_v2_bundle(), PSEUDONYMS, "/home/a")
    current = copy.deepcopy(baseline_value)
    current["sandbox"]["attributes"] = {}
    for value in (baseline_value, current):  # the deployment identity is the sandbox scope's
        value["sandbox"]["attributes"].pop("deployment", None)
    baseline = raw(baseline_value)
    identity = {"kind": "local_agent_key", "value": "executor"}
    result = compare_alignment(
        alignment(baseline, identity=identity), baseline, raw(current), current_agent_key="executor")
    assert result["reason"] != "CONTRACT_MISMATCH"


def test_alignment_contract_and_output_schemas_are_closed_and_versioned():
    active = alignment()
    assert alignment_problems(active) == []
    validate("alignment-version-v1.schema.json", active)
    for name in (
        "active-binding-v1.schema.json",
        "alignment-version-v1.schema.json",
        "drift-result-v1.schema.json",
        "drift-result-v3.schema.json",
        "drift-result-v4.schema.json",
        "drift-result-v5.schema.json",
        "drift-result-v6.schema.json",
        "evidence-bundle-v1.schema.json",
        "evidence-bundle-v2.schema.json",
    ):
        schema = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)

    binding = {
        "binding_contract_version": 1,
        "agent_identity": active["agent_identity"],
        "alignment_version_id": active["alignment_version_id"],
        "switched_at": "2026-09-24T00:02:00Z",
    }
    validate("active-binding-v1.schema.json", binding)


def test_result_detail_is_bounded_without_losing_total_count():
    current = bundle()
    for index in range(MAX_DRIFT_CHANGES + 1):
        current["attributes"][f"added_{index:04d}"] = {
            "value": index,
            "status": "ANSWERED",
            "tier": "observed",
            "authored_by": "none",
        }
    result = compare_alignment(alignment(), BASELINE_RAW, raw(current))
    assert result["change_count"] == MAX_DRIFT_CHANGES + 1
    assert len(result["changes"]) == MAX_DRIFT_CHANGES
    assert result["truncated"] is True
    validate("drift-result-v3.schema.json", result)


def test_measured_bundle_headroom_and_request_bound_are_explicit():
    # The checked-in fixture is a real redacted RailMon bundle.  This expanded
    # fixture models a high-cardinality observation without manufacturing a
    # second schema: every added entry is a valid evidence attribute.
    representative = bundle()
    for index in range(1_000):
        representative["attributes"][f"representative_{index:04d}"] = {
            "value": [f"destination-{item:03d}.example" for item in range(10)],
            "status": "ANSWERED",
            "tier": "observed",
            "authored_by": "none",
            "method": "representative high-cardinality collection",
        }
    representative_raw = raw(representative)
    assert len(BASELINE_RAW) < 16 * 1024
    assert 128 * 1024 < len(representative_raw) < MAX_ASP_BUNDLE_BYTES // 2
    assert parse_bundle(representative_raw)["bundle_version"] == 1

    with pytest.raises(BundleValidationError, match=str(MAX_ASP_BUNDLE_BYTES)):
        parse_bundle(b" " * (MAX_ASP_BUNDLE_BYTES + 1))


def test_result_has_serialized_byte_bound_and_shared_pagination_limits():
    current = bundle()
    # Long attribute names make the byte cap bind before the count cap while
    # keeping the result redacted and the input below its independent limit.
    for index in range(MAX_DRIFT_CHANGES):
        current["attributes"][f"changed_{index:04d}_" + ("x" * 700)] = {
            "value": index,
            "status": "ANSWERED",
            "tier": "observed",
            "authored_by": "none",
        }
    result = compare_alignment(alignment(), BASELINE_RAW, raw(current))
    wire = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode()

    assert result["change_count"] == MAX_DRIFT_CHANGES
    assert len(result["changes"]) < result["change_count"]
    assert result["truncated"] is True
    assert len(wire) <= MAX_DRIFT_RESULT_BYTES
    assert (DEFAULT_DRIFT_PAGE_SIZE, MAX_DRIFT_PAGE_SIZE) == (100, 500)
    validate("drift-result-v3.schema.json", result)


SANDBOX_ATTRIBUTE_NAMES = ("container_identity", "image_digest", "mounts", "deployment")


def _v2_bundle(*, agent_key: str = "executor") -> dict:
    """A minimal, schema-valid evidence bundle v2 (DR-109), split into one
    shared sandbox scope plus one keyed agent scope exactly the way
    `compose_evidence_bundle_v2.py`'s real composer splits its
    `SANDBOX_ATTRIBUTES` set — so `deployment` lands in `sandbox.attributes`,
    same as a real RailMon-composed bundle, not in the agent's."""
    changed = bundle()
    changed["bundle_version"] = 2
    inputs = changed.pop("inputs_attempted")
    attributes = changed.pop("attributes")
    sandbox_attributes = {
        name: attributes.pop(name) for name in SANDBOX_ATTRIBUTE_NAMES if name in attributes
    }
    changed["sandbox"] = {"inputs_attempted": inputs, "attributes": sandbox_attributes}
    changed["agents"] = [
        {
            "agent_key": agent_key,
            "discovery_status": "available",
            "inputs_attempted": inputs,
            "attributes": attributes,
        },
    ]
    return changed


def test_a_v2_bundle_passes_the_vendored_v2_schema_structurally():
    validate("evidence-bundle-v2.schema.json", _v2_bundle())


def test_a_v2_agent_railmon_cannot_scope_is_accepted_not_refused():
    # RailMon marks every agent-scoped attribute of an available agent with no
    # scan.config_roots BLIND/MULTI_AGENT_SCOPE_UNRESOLVED (railmon#31). A
    # vendored schema one reason behind refused that whole real collection.
    value = _v2_bundle()
    agent = value["agents"][0]
    agent["attributes"] = {
        name: {
            "value": None,
            "status": "BLIND",
            "reason": "MULTI_AGENT_SCOPE_UNRESOLVED",
            "tier": attribute.get("tier", "observed"),
        }
        for name, attribute in agent["attributes"].items()
    }
    assert agent["attributes"], "fixture must carry agent-scoped attributes"
    validate("evidence-bundle-v2.schema.json", value)
    assert bundle_problems(value) == []


def test_a_v2_bundle_is_accepted_and_deployment_identity_resolves_from_sandbox():
    # DR-109 M1: RailDash now consumes v2, not just refuses it by name.
    value = _v2_bundle()
    assert bundle_problems(value) == []
    parsed = parse_bundle(raw(value))
    assert resolve_identity(parsed) == {
        "kind": "deployment_environment",
        "value": {"deployment": "payments-agent", "namespace": "production"},
    }


def test_a_v2_bundle_with_no_deployment_identity_resolves_to_its_agent_keys():
    value = _v2_bundle()
    value["sandbox"]["attributes"]["deployment"]["status"] = "ABSENT"
    value["sandbox"]["attributes"]["deployment"]["value"] = None
    del value["sandbox"]["attributes"]["deployment"]["authored_by"]
    assert bundle_problems(value) == []
    assert resolve_identity(parse_bundle(raw(value))) == {
        "kind": "local_agent_keys",
        "value": ["executor"],
    }


def test_an_unsupported_bundle_version_is_refused_by_name_not_by_schema_noise():
    # A version this RailDash does not understand at all is refused with one
    # clear reason naming both versions it does accept, not the dozen
    # "unknown property"/"required field missing" errors either validator
    # would otherwise raise across every field the wrong version doesn't have.
    value = _v2_bundle()
    value["bundle_version"] = 3
    problems = bundle_problems(value)
    assert problems == [
        "bundle_version: this RailDash only accepts evidence bundle v1 or v2, got 3"
    ]

    with pytest.raises(BundleValidationError, match=r"^invalid evidence bundle: bundle_version.*only accepts.*v1.*v2"):
        parse_bundle(raw(value))


@pytest.mark.parametrize(
    "mutate,expected",
    [
        (lambda v: v["agents"].append({**v["agents"][0], "agent_key": "aardvark"}), "sorted ascending"),
        (lambda v: v["agents"].append({**v["agents"][0]}), "must be unique"),
        (lambda v: v["agents"][0].__setitem__("agent_key", "default"), "must not be 'default'"),
    ],
)
def test_v2_agent_key_rules_the_schema_cannot_express(mutate, expected):
    value = _v2_bundle()
    mutate(value)
    problems = bundle_problems(value)
    assert any(expected in problem for problem in problems), problems


def test_v2_attestation_ref_must_resolve_in_either_scope():
    value = _v2_bundle()
    value["sandbox"]["attributes"]["image_digest"]["attestation_ref"] = "missing"
    problems = bundle_problems(value)
    assert any(
        problem == "sandbox.attributes.image_digest.attestation_ref: does not resolve"
        for problem in problems
    ), problems

    value = _v2_bundle()
    value["agents"][0]["attributes"]["framework_identity"]["attestation_ref"] = "missing"
    problems = bundle_problems(value)
    assert any(
        problem == "agents[0].attributes.framework_identity.attestation_ref: does not resolve"
        for problem in problems
    ), problems


def _keys_only_v2(*keys: str) -> dict:
    """A v2 collection with no deployment identity, so it resolves to its
    sorted agent keys (`local_agent_keys`)."""
    value = _v2_bundle()
    value["sandbox"]["attributes"]["deployment"]["status"] = "ABSENT"
    value["sandbox"]["attributes"]["deployment"]["value"] = None
    del value["sandbox"]["attributes"]["deployment"]["authored_by"]
    template = value["agents"][0]
    value["agents"] = [{**copy.deepcopy(template), "agent_key": key} for key in sorted(keys)]
    return value


def test_a_v2_alignment_compares_scope_by_scope_under_contract_v2():
    # DR-109: locking a multi-agent collection used to be refused outright.
    baseline_raw = raw(_keys_only_v2("executor", "planner"))
    active = alignment(baseline_raw)
    assert alignment_problems(active) == []
    assert active["agent_identity"] == {"kind": "local_agent_keys", "value": ["executor", "planner"]}

    same = compare_alignment(active, baseline_raw, baseline_raw)
    validate("drift-result-v4.schema.json", same)
    assert same["drift_contract_version"] == 4
    assert same["has_drift"] is False

    current = _keys_only_v2("executor", "planner")
    current["bundle_id"] = "bnd-fixture-v2-next"
    current["agents"][1]["discovery_status"] = "not_found"
    current["agents"][1]["attributes"].pop("tool_names")
    result = compare_alignment(active, baseline_raw, raw(current))
    validate("drift-result-v4.schema.json", result)
    assert result["changes"] == [
        {"agent_key": "planner", "type": "AGENT_CHANGED", "name": "planner", "fields": ["discovery_status"]},
        {"agent_key": "planner", "type": "ATTRIBUTE_REMOVED", "name": "tool_names", "fields": []},
    ]


def test_a_changed_agent_key_set_is_a_different_identity_not_drift():
    # With no deployment identity the declared keys *are* the identity, so a
    # manifest that declares another agent is a different subject. Agents
    # that disappear at runtime stay declared and show up as not_found.
    baseline_raw = raw(_keys_only_v2("executor", "planner"))
    result = compare_alignment(
        alignment(baseline_raw), baseline_raw, raw(_keys_only_v2("executor"))
    )
    validate("drift-result-v4.schema.json", result)
    assert result["reason"] == "IDENTITY_MISMATCH"


def test_a_v1_comparison_emits_contract_v3_with_its_spelling_version():
    result = compare_alignment(alignment(), BASELINE_RAW, BASELINE_RAW)
    validate("drift-result-v3.schema.json", result)
    assert result["drift_contract_version"] == 3
    assert result["spelling_version"] == SPELLING_VERSION


@pytest.mark.parametrize(
    "value",
    [[], ["planner", "executor"], ["executor", "executor"], ["Executor"], "executor"],
)
def test_a_local_agent_keys_identity_must_be_a_sorted_unique_key_list(value):
    active = alignment(raw(_keys_only_v2("executor")))
    active["agent_identity"]["value"] = value
    assert "agent_identity.value: invalid local agent_key list" in alignment_problems(active)


@pytest.mark.parametrize("keys", [("executor",), ("executor", "planner")])
def test_a_v2_alignment_and_its_binding_pass_the_published_schemas(keys):
    active = alignment(raw(_keys_only_v2(*keys)))
    validate("alignment-version-v1.schema.json", active)
    validate(
        "active-binding-v1.schema.json",
        {
            "binding_contract_version": 1,
            "agent_identity": active["agent_identity"],
            "alignment_version_id": active["alignment_version_id"],
            "switched_at": "2026-09-24T00:02:00Z",
        },
    )
    for name in ("drift-result-v2.schema.json", "drift-result-v4.schema.json"):
        Draft202012Validator.check_schema(json.loads((SCHEMAS / name).read_text(encoding="utf-8")))


def test_a_v2_agent_key_with_a_trailing_newline_is_refused():
    # The schema pattern is a search, where `$` matches before a final "\n";
    # the key would otherwise become an identity no alignment accepts.
    value = _keys_only_v2("executor")
    value["agents"][0]["agent_key"] = "executor\n"
    assert "agents[0].agent_key: invalid agent_key" in bundle_problems(value)


@pytest.mark.parametrize("namespace", ["", " ", 7])
def test_a_v2_deployment_value_is_held_to_the_v1_shape(namespace):
    value = _v2_bundle()
    value["sandbox"]["attributes"]["deployment"]["value"]["RAIL_NAMESPACE"] = namespace
    assert any(
        problem.startswith("sandbox.attributes.deployment.value")
        for problem in bundle_problems(value)
    )


# DR-169: RailMon's optional `window` member on a v2 attribute marks a list
# that holds only what the observation window saw.
DESTINATIONS_WINDOW = {"ignore": ["count", "error_count"]}
FILES_WINDOW = {"union": ["exec", "read", "write"]}


def _destination(host: str, count: int = 1) -> dict:
    return {"host": host, "port": 443, "count": count, "error_count": 0}


def _file(path: str, **flags: bool) -> dict:
    return {"path": path, "layer": False, "read": False, "write": False, "exec": False, **flags}


def _windowed_v2(destinations: list, files: list, *, window: bool = True) -> dict:
    value = _keys_only_v2("executor")
    agent = value["agents"][0]["attributes"]
    agent["observed_destinations"] = {
        "value": destinations, "status": "ANSWERED", "tier": "observed", "authored_by": "none",
    }
    value["sandbox"]["attributes"]["observed_file_access"] = {
        "value": files, "status": "ANSWERED", "tier": "observed", "authored_by": "none",
    }
    if window:
        agent["observed_destinations"]["window"] = DESTINATIONS_WINDOW
        value["sandbox"]["attributes"]["observed_file_access"]["window"] = FILES_WINDOW
    return value


def _window_drift(baseline: dict, current: dict) -> list:
    baseline_raw = raw(baseline)
    current = copy.deepcopy(current)
    current["bundle_id"] = "bnd-fixture-v2-next"
    result = compare_alignment(alignment(baseline_raw), baseline_raw, raw(current))
    validate("drift-result-v4.schema.json", result)
    assert result["drift_contract_version"] == 4
    assert result["comparable"] is True, result["reason"]
    return [(change["agent_key"], change["type"], change["name"], change["fields"])
            for change in result["changes"]]


@pytest.mark.parametrize(
    "window", [{}, DESTINATIONS_WINDOW, FILES_WINDOW, {"ignore": ["count"], "union": ["read"]}]
)
def test_the_vendored_v2_schema_accepts_a_window(window):
    value = _windowed_v2([_destination("a.example")], [], window=False)
    value["agents"][0]["attributes"]["observed_destinations"]["window"] = window
    validate("evidence-bundle-v2.schema.json", value)
    assert bundle_problems(value) == []


@pytest.mark.parametrize(
    "window",
    [None, [], {"counting": ["count"]}, {"ignore": "count"}, {"ignore": [1]},
     {"ignore": [""]}, {"union": ["read", "read"]}],
)
def test_the_vendored_v2_schema_rejects_a_malformed_window(window):
    value = _windowed_v2([_destination("a.example")], [], window=False)
    value["agents"][0]["attributes"]["observed_destinations"]["window"] = window
    with pytest.raises(ValidationError):
        validate("evidence-bundle-v2.schema.json", value)
    assert any("observed_destinations.window" in p for p in bundle_problems(value))


def test_v1_has_no_window_member():
    value = bundle()
    value["attributes"]["tool_names"]["window"] = {}
    assert any("window" in p for p in bundle_problems(value))


def test_a_quieter_window_and_its_counts_are_not_drift():
    baseline = _windowed_v2(
        [_destination("a.example", 9), _destination("b.example")],
        [_file("/etc/hosts", read=True), _file("/tmp/out", write=True, read=True)],
    )
    current = _windowed_v2(
        [_destination("a.example", 1)], [_file("/tmp/out", read=True)]
    )
    assert _window_drift(baseline, current) == []
    # A window seen on one side only covers both: a baseline locked before
    # RailMon emitted the member compares the same way, and the member is
    # never itself drift.
    assert _window_drift(_windowed_v2(*_lists(baseline), window=False), current) == []
    assert _window_drift(baseline, _windowed_v2(*_lists(current), window=False)) == []


def _lists(value: dict) -> tuple[list, list]:
    return (value["agents"][0]["attributes"]["observed_destinations"]["value"],
            value["sandbox"]["attributes"]["observed_file_access"]["value"])


def test_something_newly_seen_in_the_window_is_drift():
    baseline = _windowed_v2([_destination("a.example")], [_file("/etc/hosts", read=True)])
    new_host = _windowed_v2([_destination("c.example")], [_file("/etc/hosts", read=True)])
    assert _window_drift(baseline, new_host) == [
        ("executor", "ATTRIBUTE_CHANGED", "observed_destinations", ["value"]),
    ]
    newly_written = _windowed_v2([_destination("a.example")], [_file("/etc/hosts", write=True)])
    assert _window_drift(baseline, newly_written) == [
        (None, "ATTRIBUTE_CHANGED", "observed_file_access", ["value"]),
    ]
    new_file = _windowed_v2([], [_file("/etc/passwd")])
    assert _window_drift(baseline, new_file) == [
        (None, "ATTRIBUTE_CHANGED", "observed_file_access", ["value"]),
    ]


SESSIONS = "/root/.openclaw/agents/main/sessions"


def _uuid(n: int) -> str:
    return f"{n:08x}-4f50-4a6b-8c7d-9e0f1a2b3c4d"


def test_a_file_rewritten_under_a_new_uuid_is_not_newly_written():
    """DR-229 (railmon#97): a real agent writes a fresh uuid-named temp file
    every turn; the same name with another uuid is not new."""
    baseline = _windowed_v2([], [_file(f"{SESSIONS}/sessions.json.1.{_uuid(1)}.tmp", write=True),
                                 _file(f"{SESSIONS}/.openclaw-trajectory-.1.{_uuid(2)}.tmp", write=True)])
    current = _windowed_v2([], [_file(f"{SESSIONS}/sessions.json.1.{_uuid(n)}.tmp", write=True)
                                for n in range(3, 8)]
                           + [_file(f"{SESSIONS}/.openclaw-trajectory-.1.{_uuid(8).upper()}.tmp", write=True)])
    assert _window_drift(baseline, current) == []
    # The rest of the name, the directory and the access still count.
    for path, flags in (
        (f"{SESSIONS}/sessions.json.2.{_uuid(3)}.tmp", {"write": True}),
        (f"{SESSIONS}/other/sessions.json.1.{_uuid(3)}.tmp", {"write": True}),
        (f"{SESSIONS}/sessions.json.1.{_uuid(3)}.tmp", {"write": True, "exec": True}),
        (f"{SESSIONS}/sessions.json.1.not-a-uuid.tmp", {"write": True}),
    ):
        assert _window_drift(baseline, _windowed_v2([], [_file(path, **flags)])) == [
            (None, "ATTRIBUTE_CHANGED", "observed_file_access", ["value"]),
        ], path
    # Without a window the list is still compared exactly.
    assert _window_drift(_windowed_v2(*_lists(baseline), window=False),
                         _windowed_v2(*_lists(current), window=False)) != []


@pytest.mark.parametrize(("path", "template"), [
    (f"/s/sessions.json.1.{_uuid(1)}.tmp", "/s/sessions.json.1.*.tmp"),
    # A run of uuids is one `*`, never a `**` that would cross directories.
    (f"/s/{_uuid(1)}{_uuid(2)}", "/s/*"),
    (f"/s/a{_uuid(1)}-{_uuid(2)}.tmp", "/s/a*-*.tmp"),
    (f"/{_uuid(1)}/notes.txt", None),       # a uuid folds in the file name only
    ("/tmp/tmp*", None),                    # RailMon's own template stays
    (f"/proc/*/{_uuid(1)}", None),
    ("/app/agent.log", None),
    # SQLite's temp files, and mkdtemp directories (OpenClaw's CLI, every turn).
    ("/var/tmp/etilqs_155d7cc864b75a27", "/var/tmp/etilqs_*"),
    ("/var/tmp/etilqs_98d280781ef3c96", "/var/tmp/etilqs_*"),   # a leading zero dropped
    ("/var/tmp/etilqs_155d7cc864b75a27f", None),        # 17: not SQLite's
    ("/var/tmp/my-etilqs_155d7cc864b75a27", None),
    ("/h/.cache/openclaw/openclaw-sqlite-readonly-v2-jRu2h7/owner.sqlite",
     "/h/.cache/openclaw/openclaw-sqlite-readonly-v2-*/owner.sqlite"),
    ("/h/.cache/oc/oc-sqlite-AYQXpt/oc-sqlite-9gBVNb/.fs-safe-" + _uuid(1) + ".tmp",
     "/h/.cache/oc/oc-sqlite-*/oc-sqlite-*/.fs-safe-*.tmp"),
    ("/tmp/build-output/log.txt", None),                 # a word, no digit or capital
    ("/tmp/ab-Xy12cd/log.txt", None),                    # under three before the suffix
    ("/tmp/run-Xy12cde/log.txt", None),                  # 7: not mkdtemp's 6
    ("/tmp/run-Xy12cd", None),                           # a file name, not a directory
    ("/tmp/run-Xy12cd/log.txt", "/tmp/run-*/log.txt"),
    # DR-340: mktemp(1)'s default, as OpenShell's supervisor makes on each start.
    ("/tmp/tmp.Ab3dE9xQ1z/cert.pem", "/tmp/tmp.*/cert.pem"),
    ("/tmp/tmp.ab3de9xq1z/key.pem", "/tmp/tmp.*/key.pem"),
    ("/tmp/tmp.abcdefghij/key.pem", None),                # no digit or capital
    ("/tmp/tmp.Ab3dE9xQ1/cert.pem", None),                # 9: neither 6 nor mktemp's 10
    ("/tmp/tmp.Ab3dE9xQ1zz/cert.pem", None),              # 11
    ("/tmp/tmp.Ab3dE9xQ1z", None),                        # a file name, not a directory
    ("/srv/tmp.Ab3dE9xQ1z/cert.pem", None),               # outside a temp directory
    # Outside a temp or cache directory such a name is someone's choice.
    ("/home/u/work/client-Acme01/notes.md", None),
    ("/var/log/app/logs-202610/a.log", None),
    ("/h/.cache-Ab12cd/x", None),                       # .cache itself doesn't fold
    ("/var/tmp/etilqs_abc\n", None),                    # Python's $ would take it
    # A date in the file name (DR-299: OpenClaw's daily log), not in a directory.
    ("/tmp/openclaw/openclaw-2026-11-14.log", "/tmp/openclaw/openclaw-*.log"),
    ("/var/log/app/2026-11-14/a.log", None),
    (f"/s/run-2026-11-14{_uuid(1)}.json", "/s/run-*.json"),   # one `*`, never `**`
    ("/s/build-12026-11-14.log", None),                       # inside a longer number
    ("/s/report-2026-13-01.txt", None),                       # no month 13
    ("/s/v2026-11-145.txt", None),
    # An O_TMPFILE (DR-304: OpenClaw on Node 26): `#<inode> (deleted)`.
    ("/var/tmp/#8083505 (deleted)", "/var/tmp/#* (deleted)"),
    ("/home/node/work/#12 (deleted)", "/home/node/work/#* (deleted)"),
    ("/var/tmp/notes.txt (deleted)", None),                   # a named file, deleted
    ("/var/tmp/#8083505", None),
    ("/var/tmp/#80a3505 (deleted)", None),
    ("/var/tmp/x#8083505 (deleted)", None),
    ("/var/tmp/#8083505 (deleted)\n", None),
])
def test_generated_name_template(path, template):
    assert generated_name_template(path) == template


def test_a_real_agents_fresh_sqlite_and_mkdtemp_names_are_not_newly_written():
    """OpenClaw's CLI, one process per turn, writes SQLite temp files in
    /var/tmp and a fresh mkdtemp directory under ~/.cache on every turn."""
    cache = "/home/node/.cache/openclaw"
    baseline = _windowed_v2([], [_file("/var/tmp/etilqs_155d7cc864b75a27", write=True),
                                 _file(f"{cache}/openclaw-sqlite-readonly-v2-jRu2h7/owner.sqlite",
                                       write=True)])
    current = _windowed_v2([], [_file("/var/tmp/etilqs_e41fab04de771bb7", write=True),
                                _file("/var/tmp/etilqs_291fae92afdae74e", write=True),
                                _file(f"{cache}/openclaw-sqlite-readonly-v2-QOnshQ/owner.sqlite",
                                      write=True)])
    assert _window_drift(baseline, current) == []
    for path in (f"{cache}/openclaw-sqlite-readonly-v2-QOnshQ/other.sqlite",
                 f"{cache}/elsewhere-QOnshQ/owner.sqlite",
                 "/var/tmp/exfil.tar"):
        assert _window_drift(baseline, _windowed_v2([], [_file(path, write=True)])) == [
            (None, "ATTRIBUTE_CHANGED", "observed_file_access", ["value"]),
        ], path


def test_openshells_supervisor_files_in_a_new_mktemp_folder_are_not_newly_written():
    """DR-340 (raildash#148): after a sandbox restart OpenShell's
    supervisor writes its cert.pem and key.pem in a new `mktemp -d` folder,
    `tmp.` and 10 random letters and digits."""
    baseline = _windowed_v2([], [_file("/tmp/tmp.Ab3dE9xQ1z/cert.pem", write=True),
                                 _file("/tmp/tmp.Ab3dE9xQ1z/key.pem", write=True)])
    current = _windowed_v2([], [_file("/tmp/tmp.k7QpZ2mW0c/cert.pem", write=True),
                                _file("/tmp/tmp.k7QpZ2mW0c/key.pem", write=True)])
    assert _window_drift(baseline, current) == []
    # Another file in such a folder, or a chosen name elsewhere, is still new.
    for path in ("/tmp/tmp.k7QpZ2mW0c/exfil.tar", "/tmp/stage.k7QpZ2mW0c/cert.pem"):
        assert _window_drift(baseline, _windowed_v2([], [_file(path, write=True)])) == [
            (None, "ATTRIBUTE_CHANGED", "observed_file_access", ["value"]),
        ], path


def test_an_o_tmpfile_is_not_newly_written_under_a_new_inode():
    """DR-304 (datrail-project run 43633933388): on Node 26, OpenClaw writes
    anonymous temp files, which the kernel names `/var/tmp/#<inode>
    (deleted)`, new inodes every run."""
    baseline = _windowed_v2([], [_file("/var/tmp/#8083494 (deleted)", write=True)])
    current = _windowed_v2([], [_file("/var/tmp/#8083505 (deleted)", write=True),
                                _file("/var/tmp/#8083514 (deleted)", write=True)])
    assert _window_drift(baseline, current) == []
    # One in another directory, or a named file, is still new.
    for path in ("/home/node/#8083505 (deleted)", "/var/tmp/exfil.tar (deleted)"):
        assert _window_drift(baseline, _windowed_v2([], [_file(path, write=True)])) == [
            (None, "ATTRIBUTE_CHANGED", "observed_file_access", ["value"]),
        ], path


def test_a_daily_log_rolling_over_at_midnight_is_not_newly_written():
    """DR-299 (datrail-project run 43530782675): OpenClaw writes
    `/tmp/openclaw/openclaw-<date>.log`; a run crossing midnight UTC opened
    the next day's file and read as DRIFT_DETECTED."""
    baseline = _windowed_v2([], [_file("/tmp/openclaw/openclaw-2026-11-13.log", write=True)])
    current = _windowed_v2([], [_file("/tmp/openclaw/openclaw-2026-11-13.log", write=True),
                                _file("/tmp/openclaw/openclaw-2026-11-14.log", write=True)])
    assert _window_drift(baseline, current) == []
    # Another file next to it is still new.
    for path in ("/tmp/openclaw/exfil-2026-11-14.tar", "/tmp/openclaw/notes.txt"):
        assert _window_drift(baseline, _windowed_v2([], [_file(path, write=True)])) == [
            (None, "ATTRIBUTE_CHANGED", "observed_file_access", ["value"]),
        ], path


def test_an_all_lower_case_mkdtemp_name_of_a_known_family_folds_too():
    """DR-267 (datrail-project run 40844275024): six random letters and
    digits are all lower case about once in 180, and OpenClaw's CLI makes
    several such directories a turn, so `openclaw-sqlite-readonly-v2-gbxhrn`
    read as a newly written path. A family either list shows folds it; a
    lone name of that shape is still someone's choice."""
    cache = "/home/node/.cache/openclaw"
    baseline = _windowed_v2([], [_file(f"{cache}/openclaw-sqlite-readonly-v2-jRu2h7/owner.sqlite", write=True)])
    for fresh in ("gbxhrn", "QOnshQ"):
        current = _windowed_v2([], [_file(f"{cache}/openclaw-sqlite-readonly-v2-{fresh}/owner.sqlite", write=True)])
        assert _window_drift(baseline, current) == [], fresh
    # And the other way round: a lower-case name locked in the baseline.
    lower = _windowed_v2([], [_file(f"{cache}/openclaw-sqlite-readonly-v2-gbxhrn/owner.sqlite", write=True)])
    later = _windowed_v2([], [_file(f"{cache}/openclaw-sqlite-readonly-v2-QOnshQ/owner.sqlite", write=True)])
    assert _window_drift(lower, later) == []
    # No family: pip-wheels is a name, and a new one is new.
    pip = _windowed_v2([], [_file("/home/node/.cache/pip-wheels/a.whl", write=True)])
    assert _window_drift(baseline, pip) == [(None, "ATTRIBUTE_CHANGED", "observed_file_access", ["value"])]
    assert mkdtemp_families([f"{cache}/openclaw-sqlite-readonly-v2-jRu2h7/x", "/home/node/.cache/pip-wheels/a",
                             "/tmp/ab-Xy12cd/x", "/tmp/tmp*/x", "/srv/run-Xy12cd/x"]) == {"openclaw-sqlite-readonly-v2-"}
    assert generated_name_template("/tmp/run-gbxhrn/x") is None
    assert generated_name_template("/tmp/run-gbxhrn/x", frozenset({"run-"})) == "/tmp/run-*/x"


def _capped(value: dict, *, note: str) -> dict:
    attribute = value["sandbox"]["attributes"]["observed_file_access"]
    attribute.update(status="PARTIAL", reason="SIZE_CAP_EXCEEDED", note=note)
    return value


CAPPED_NOTE = ("more distinct files than the cap (reads are left out first): "
               "files may be missing from this list")


def test_a_read_the_capped_baseline_could_not_list_is_not_newly_seen():
    """DR-229 (railmon#97): RailMon keeps every write, then reads by path, up
    to its cap. A read past the baseline's last listed read was left out,
    seen or not, so it is not new; one before it would have been listed."""
    files = [_file("/app/out", write=True), _file("/b/1", read=True), _file("/b/5", read=True)]
    baseline = _capped(_windowed_v2([], files), note=CAPPED_NOTE)
    later = _capped(_windowed_v2([], [*files[:2], _file("/c/node-cache/abc", read=True)]), note=CAPPED_NOTE)
    assert _window_drift(baseline, later) == []
    for current in (
        [*files, _file("/b/3", read=True)],                # sorts before /b/5: it would be listed
        [*files, _file("/c/new", write=True)],             # writes are never left out first
        [*files, _file("/c/new", read=True, exec=True)],
    ):
        value = _capped(_windowed_v2([], current), note=CAPPED_NOTE)
        assert _window_drift(baseline, value) == [
            (None, "ATTRIBUTE_CHANGED", "observed_file_access", ["value"]),
        ], current
    # The note, not the reason, says reads were left out: a probe gap that
    # was also unreachable is NO_SOURCE_ACCESS with the same note.
    unreachable = copy.deepcopy(baseline)
    unreachable["sandbox"]["attributes"]["observed_file_access"]["reason"] = "NO_SOURCE_ACCESS"
    later_unreachable = copy.deepcopy(later)
    later_unreachable["sandbox"]["attributes"]["observed_file_access"]["reason"] = "NO_SOURCE_ACCESS"
    assert _window_drift(unreachable, later_unreachable) == []
    # A baseline PARTIAL for another gap (an unnamed file) left no read out.
    other = _capped(_windowed_v2([], files), note="a file whose path filesnoop could not read, "
                    "or longer than the cap: files may be missing from this list")
    later_other = copy.deepcopy(later)
    later_other["sandbox"]["attributes"]["observed_file_access"]["note"] = (
        other["sandbox"]["attributes"]["observed_file_access"]["note"])
    assert _window_drift(other, later_other) == [
        (None, "ATTRIBUTE_CHANGED", "observed_file_access", ["value"]),
    ]


def test_a_windowed_attribute_still_drifts_on_its_qualifiers():
    baseline = _windowed_v2([_destination("a.example")], [])
    current = copy.deepcopy(baseline)
    current["agents"][0]["attributes"]["observed_destinations"]["status"] = "PARTIAL"
    current["agents"][0]["attributes"]["observed_destinations"]["reason"] = "NO_SOURCE_ACCESS"
    current["agents"][0]["attributes"]["observed_destinations"]["value"] = []
    assert _window_drift(baseline, current) == [
        ("executor", "ATTRIBUTE_CHANGED", "observed_destinations", ["status", "reason"]),
    ]


def test_without_a_window_a_list_is_compared_exactly_as_before():
    baseline = _windowed_v2(
        [_destination("a.example", 9)], [_file("/tmp/out", write=True)], window=False
    )
    current = _windowed_v2([_destination("a.example", 1)], [_file("/tmp/out")], window=False)
    assert _window_drift(baseline, current) == [
        (None, "ATTRIBUTE_CHANGED", "observed_file_access", ["value"]),
        ("executor", "ATTRIBUTE_CHANGED", "observed_destinations", ["value"]),
    ]


def _windowed_v1(destinations: list, files: list, tools: list | None = None) -> dict:
    value = bundle()
    attributes = value["attributes"]
    attributes["observed_destinations"] = {
        "value": destinations, "status": "ANSWERED", "tier": "observed", "authored_by": "none",
    }
    attributes["observed_file_access"] = {
        "value": files, "status": "ANSWERED", "tier": "observed", "authored_by": "none",
    }
    if tools is not None:
        attributes["tool_names"] = {
            "value": tools, "status": "ANSWERED", "tier": "observed", "authored_by": "none",
        }
    return value


def _v1_window_drift(baseline: dict, current: dict) -> list:
    baseline_raw = raw(baseline)
    current = copy.deepcopy(current)
    current["bundle_id"] = "bnd-fixture-next"
    result = compare_alignment(alignment(baseline_raw), baseline_raw, raw(current))
    validate("drift-result-v3.schema.json", result)
    assert result["comparable"] is True, result["reason"]
    return [(change["type"], change["name"], change["fields"]) for change in result["changes"]]


def test_a_v1_bundle_reads_railmons_window_lists_as_windows():
    # DR-217 (RC-411's window-quieter and window-recounted): v1 cannot declare
    # a `window`, but a single RailMon scan writes v1 with the same lists, so
    # a re-scan of an unchanged agent that saw less, or counted differently,
    # is not drift.
    baseline = _windowed_v1(
        [_destination("a.example", 9), _destination("b.example")],
        [_file("/etc/hosts", read=True), _file("/tmp/out", write=True, read=True)],
        ["read_file", "search"],
    )
    quieter = _windowed_v1(
        [_destination("a.example", 1)], [_file("/tmp/out", read=True)], ["search"]
    )
    assert _v1_window_drift(baseline, quieter) == []
    recounted = _windowed_v1(
        [_destination("b.example", 4), _destination("a.example", 2)],
        [_file("/etc/hosts", read=True), _file("/tmp/out", write=True, read=True)],
        ["read_file", "search"],
    )
    assert _v1_window_drift(baseline, recounted) == []


def test_something_newly_seen_in_a_v1_window_is_still_drift():
    baseline = _windowed_v1([_destination("a.example")], [_file("/etc/hosts", read=True)], ["search"])
    assert _v1_window_drift(
        baseline, _windowed_v1([_destination("c.example")], [_file("/etc/hosts", read=True)], ["search"])
    ) == [("ATTRIBUTE_CHANGED", "observed_destinations", ["value"])]
    assert _v1_window_drift(
        baseline, _windowed_v1([_destination("a.example")], [_file("/etc/hosts", write=True)], ["search"])
    ) == [("ATTRIBUTE_CHANGED", "observed_file_access", ["value"])]
    assert _v1_window_drift(
        baseline, _windowed_v1([_destination("a.example")], [_file("/etc/hosts", read=True)], ["exec"])
    ) == [("ATTRIBUTE_CHANGED", "tool_names", ["value"])]
    # Qualifiers are still compared exactly, and a list RailMon does not
    # window is not read as one.
    blind = _windowed_v1([_destination("a.example")], [_file("/etc/hosts", read=True)], ["search"])
    blind["attributes"]["observed_destinations"] = {
        "value": None, "status": "BLIND", "tier": "observed", "reason": "NO_SOURCE_ACCESS",
    }
    assert _v1_window_drift(baseline, blind) == [
        ("ATTRIBUTE_CHANGED", "observed_destinations", ["status", "reason", "authored_by"]),
    ]
    fewer_mounts = copy.deepcopy(baseline)
    fewer_mounts["attributes"]["mounts"]["value"] = []
    assert ("ATTRIBUTE_CHANGED", "mounts", ["value"]) in _v1_window_drift(baseline, fewer_mounts)


def test_a_v1_written_files_served_fields_and_content_read_are_not_drift():
    # DR-337: RailMon adds both to a v2 window's `ignore` when an item has
    # them; a v1 comparison reads them the same way, so a file read again,
    # or holding a new field, is the guardrail's to judge, not drift.
    note = _file("/work/ticket-note.md", write=True)
    baseline = _windowed_v1([_destination("a.example")], [note])
    read = {**note, "content_read": "read",
            "served_fields": [{"host": "crm.example", "method": "GET", "field": "email"}]}
    assert _v1_window_drift(baseline, _windowed_v1([_destination("a.example")], [read])) == []
    gone = {**read, "content_read": "gone"}
    assert _v1_window_drift(_windowed_v1([_destination("a.example")], [read]),
                            _windowed_v1([_destination("a.example")], [gone])) == []
    # A newly written file still is.
    assert _v1_window_drift(baseline, _windowed_v1(
        [_destination("a.example")], [read, _file("/work/other.md", write=True)],
    )) == [("ATTRIBUTE_CHANGED", "observed_file_access", ["value"])]


def _railmon_composer(railmon):
    return railmon / "app" / "scan" / "compose_evidence_bundle_v2.py"


def test_the_v1_window_ignore_when_present_table_is_railmons():
    schemas = _railmon_schema("evidence-bundle-v2.schema.json")
    composer = (
        None if schemas is None
        else _railmon_composer(schemas.parents[1])
    )
    if composer is None or not composer.is_file():
        message = "no RailMon checkout with app/scan -- can't check V1_WINDOW_IGNORE_WHEN_PRESENT"
        if _running_in_ci():
            pytest.fail(message + "; CI must check RailMon's app/scan out")
        pytest.skip(message)
    table = next(
        node.value
        for node in ast.parse(composer.read_text()).body
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", None) == "WINDOW_IGNORE_WHEN_PRESENT"
    )
    assert ast.literal_eval(table) == V1_WINDOW_IGNORE_WHEN_PRESENT


def test_the_v1_window_table_is_railmons():
    # RailMon's composer declares `window` on v2 from one table, which says
    # consumers hard-code it. Read it from RailMon's source, not imported.
    schemas = _railmon_schema("evidence-bundle-v2.schema.json")
    composer = (
        None if schemas is None
        else _railmon_composer(schemas.parents[1])
    )
    if composer is None or not composer.is_file():
        message = "no RailMon checkout with app/scan -- can't check V1_WINDOW_LISTS"
        if _running_in_ci():
            pytest.fail(message + "; CI must check RailMon's app/scan out")
        pytest.skip(message)
    table = next(
        node.value
        for node in ast.parse(composer.read_text()).body
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", None) == "WINDOW_LISTS"
    )
    assert ast.literal_eval(table) == V1_WINDOW_LISTS


def test_a_window_that_saw_nothing_is_an_empty_list_not_a_value_change():
    baseline = _windowed_v2([_destination("a.example")], [])
    current = copy.deepcopy(baseline)
    destinations = current["agents"][0]["attributes"]["observed_destinations"]
    destinations.update(status="ABSENT", value=None, method="no destination seen in the window")
    del destinations["authored_by"]
    fields = ["status", "authored_by", "method"]
    assert _window_drift(baseline, current) == [
        ("executor", "ATTRIBUTE_CHANGED", "observed_destinations", fields),
    ]
    assert _window_drift(current, baseline) == [
        ("executor", "ATTRIBUTE_CHANGED", "observed_destinations", ["value", *fields]),
    ]


# DR-193: RailMon carries dynamic agent data and publishes which attributes
# hold it; RailDash leaves their values out of every comparison.
def _instance(hostname: str, pid: int) -> dict:
    return {
        "value": {"hostname": hostname, "process": {"pid": pid, "cwd": "/work"}},
        "status": "ANSWERED", "tier": "observed", "authored_by": "none",
    }


def test_the_vendored_groups_name_agent_instance_dynamic():
    assert DYNAMIC_ATTRIBUTES == {"agent_instance"}


def test_a_v1_dynamic_value_is_never_drift_but_its_qualifiers_are():
    baseline = bundle()
    baseline["attributes"]["agent_instance"] = _instance("3f2a9c", 17)
    current = copy.deepcopy(baseline)
    current["attributes"]["agent_instance"] = _instance("9b8d7e", 23)
    baseline_raw = raw(baseline)
    result = compare_alignment(alignment(baseline_raw), baseline_raw, raw(current))
    assert (result["comparable"], result["changes"]) == (True, [])
    # As for container_identity (DR-118): a probe that stops answering is drift.
    current["attributes"]["agent_instance"]["status"] = "PARTIAL"
    current["attributes"]["agent_instance"]["reason"] = "NO_SOURCE_ACCESS"
    result = compare_alignment(alignment(baseline_raw), baseline_raw, raw(current))
    assert result["changes"] == [
        {"type": "ATTRIBUTE_CHANGED", "name": "agent_instance", "fields": ["status", "reason"]}
    ]
    # Present on one side only is a change, as for any attribute: RailMon
    # always emits it, ANSWERED or ABSENT.
    del current["attributes"]["agent_instance"]
    result = compare_alignment(alignment(baseline_raw), baseline_raw, raw(current))
    assert [change["type"] for change in result["changes"]] == ["ATTRIBUTE_REMOVED"]


def test_a_v2_dynamic_value_is_never_drift_and_a_static_one_still_is():
    baseline = _windowed_v2([_destination("a.example")], [])
    baseline["agents"][0]["attributes"]["agent_instance"] = _instance("3f2a9c", 17)
    current = copy.deepcopy(baseline)
    current["agents"][0]["attributes"]["agent_instance"] = _instance("9b8d7e", 23)
    assert _window_drift(baseline, current) == []
    current["agents"][0]["attributes"]["tool_names"]["value"] = ["shell.run"]
    assert _window_drift(baseline, current) == [
        ("executor", "ATTRIBUTE_CHANGED", "tool_names", ["value"]),
    ]


# ── DR-242: values are compared in their one spelling ─────────────────────────


def _answered(value: object) -> dict:
    return {
        "authored_by": "platform",
        "method": "docker inspect",
        "note": "a spelled value",
        "status": "ANSWERED",
        "tier": "declared",
        "value": value,
    }


_MOUNTS = [
    {"source": "/data/exports", "target": "/data", "mode": "ro"},
    {"source": "/srv/cache", "target": "/cache", "mode": "rw"},
]

# One reading spelled two ways, and in two orders: the baseline as RailMon
# might send it once, then as another runtime or a re-scan writes it.
_ONE_READING = {
    "user": ("root", "0"),
    "mounts": (
        _MOUNTS,
        [
            {"source": "/srv/cache/", "target": "/cache", "mode": "read-write"},
            {"source": "/data//exports", "target": "/data/", "mode": "read-only"},
        ],
    ),
    "inference_endpoint": ("https://api.example.com/v1", "HTTPS://API.example.com:443/v1"),
    "permissions": (
        {"privileged": False, "cap_add": ["CAP_NET_ADMIN", "CAP_SYS_PTRACE"]},
        {"privileged": False, "cap_add": ["sys_ptrace", "NET_ADMIN"]},
    ),
    "framework_identity": ({"node": "24.20.0"}, {"node": "v24.20.0"}),
}


def _spelled(side: int) -> dict:
    value = bundle()
    for name, readings in _ONE_READING.items():
        value["attributes"][name] = _answered(readings[side])
    return value


def test_a_bundle_that_differs_only_in_spelling_and_order_is_not_drift():
    """The design's acceptance: a locked baseline, and a bundle whose every
    difference is a spelling or an order, report no change."""
    baseline_raw = raw(_spelled(0))
    current = _spelled(1)
    assert all(
        current["attributes"][name] != parse_bundle(baseline_raw)["attributes"][name]
        for name in _ONE_READING
    ), "every case must differ as sent"
    result = compare_alignment(alignment(baseline_raw), baseline_raw, raw(current))
    validate("drift-result-v3.schema.json", result)
    assert (result["has_drift"], result["changes"]) == (False, [])


def test_a_v2_scope_that_differs_only_in_spelling_and_order_is_not_drift():
    def v2(side: int) -> dict:
        value = _v2_bundle()
        for name, readings in _ONE_READING.items():
            # RailMon gives each attribute to one scope, so the agent's reading
            # replaces the sandbox's rather than standing beside it.
            value["sandbox"]["attributes"].pop(name, None)
            value["agents"][0]["attributes"][name] = _answered(readings[side])
        return value

    baseline_raw = raw(v2(0))
    result = compare_alignment(alignment(baseline_raw), baseline_raw, raw(v2(1)))
    validate("drift-result-v4.schema.json", result)
    assert result["spelling_version"] == SPELLING_VERSION
    assert (result["has_drift"], result["changes"]) == (False, [])


@pytest.mark.parametrize(
    ("name", "one", "other"),
    [
        ("user", "root", "ROOT"),  # Linux reads ROOT as an account of its own
        ("user", "root", "0:0"),  # only one names its group
        ("inference_endpoint", "https://api.example.com/v1", "https://api.example.com/v1/"),
        ("mounts", _MOUNTS[:1], [{**_MOUNTS[0], "mode": "rw"}]),
    ],
)
def test_two_values_that_are_only_alike_are_still_drift(name, one, other):
    baseline = bundle()
    baseline["attributes"][name] = _answered(one)
    current = bundle()
    current["attributes"][name] = _answered(other)
    baseline_raw = raw(baseline)
    result = compare_alignment(alignment(baseline_raw), baseline_raw, raw(current))
    assert result["changes"] == [{"type": "ATTRIBUTE_CHANGED", "name": name, "fields": ["value"]}]


def test_a_value_that_is_not_a_reading_is_compared_as_sent():
    """Only an ANSWERED or PARTIAL value is respelled: a TEMPLATED one is not
    yet the value it will be."""
    def templated(value: str) -> dict:
        changed = bundle()
        changed["attributes"]["user"] = {**_answered(value), "status": "TEMPLATED", "authored_by": "none"}
        return changed

    baseline_raw = raw(templated("root"))
    result = compare_alignment(alignment(baseline_raw), baseline_raw, raw(templated("0")))
    assert result["changes"] == [{"type": "ATTRIBUTE_CHANGED", "name": "user", "fields": ["value"]}]


def test_values_are_compared_as_canonical_json_not_python_equality():
    """`1 == True` in Python; as JSON they are two readings."""
    baseline = bundle()
    baseline["attributes"]["system_prompt_present"] = _answered(1)
    current = bundle()
    current["attributes"]["system_prompt_present"] = _answered(True)
    assert bundle_problems(baseline) == [] and bundle_problems(current) == []
    baseline_raw = raw(baseline)
    result = compare_alignment(alignment(baseline_raw), baseline_raw, raw(current))
    assert result["changes"] == [
        {"type": "ATTRIBUTE_CHANGED", "name": "system_prompt_present", "fields": ["value"]}
    ]


def test_a_v2_bundle_whose_scopes_disagree_is_refused_as_rail_center_refuses_it():
    """DR-225: RailMon gives each attribute to one scope, so two readings of it
    are a producer bug, and no rule for picking one is safe."""
    value = _v2_bundle()
    value["sandbox"]["attributes"]["user"] = _answered("root")
    value["agents"][0]["attributes"]["user"] = _answered("app")
    assert bundle_problems(value) == [
        "agents.executor.attributes.user: the sandbox scope gives a different reading"
    ]
    with pytest.raises(BundleValidationError):
        parse_bundle(raw(value))


def test_two_scopes_spelling_one_reading_two_ways_are_accepted():
    value = _v2_bundle()
    value["sandbox"]["attributes"]["user"] = _answered("root")
    value["agents"][0]["attributes"]["user"] = _answered("0")
    assert bundle_problems(value) == []


def test_the_bundle_keeps_the_spelling_it_was_sent_in():
    """Respelling is the comparison's: the stored evidence is what RailMon sent."""
    sent = _spelled(1)
    assert parse_bundle(raw(sent))["attributes"]["user"]["value"] == "0"


def _railmon_spelling(module: str = "asp_spelling.py") -> Path | None:
    """RailMon's `python/asp_spelling/<module>`, found as its schemas are."""
    schemas_dir = os.environ.get("RAILMON_SCHEMAS_DIR")
    if schemas_dir:
        path = Path(schemas_dir).parent / "python" / "asp_spelling" / module
        return path if path.is_file() else None
    schema = _railmon_schema("evidence-bundle-v1.schema.json")
    if schema is None:
        return None
    path = schema.parents[1] / "python" / "asp_spelling" / module
    return path if path.is_file() else None


@pytest.mark.parametrize("module", ["asp_spelling.py", "asp_normalize.py"])
def test_vendored_spelling_is_byte_for_byte_identical_to_railmon(module):
    """Rail Center installs the same files from RailMon, so a copy that drifted
    would read one agent two ways."""
    railmon_copy = _railmon_spelling(module)
    if railmon_copy is None:
        message = f"no RailMon python/asp_spelling/{module} found -- can't check it for drift"
        if _running_in_ci():
            pytest.fail(message + "; CI must check RailMon's python/asp_spelling out")
        pytest.skip(message)
    vendored = Path(__file__).parents[1] / "raildash" / module
    assert vendored.read_bytes() == railmon_copy.read_bytes(), (
        f"raildash/{module} has drifted from RailMon's copy ({railmon_copy}) -- "
        "re-vendor it byte-for-byte"
    )


def test_drift_cause_keeps_doubtful_changes_the_agents():
    """DR-359: only a change that is surely in RailMon's view alone is
    `visibility`; added, removed, agent and attestation changes stay `agent`."""
    from raildash.asp import drift_cause

    answered = {"status": "ANSWERED", "value": ["a"]}
    other = {"status": "ANSWERED", "value": ["b"]}
    blind = {"status": "BLIND", "reason": "NO_SOURCE_ACCESS", "value": None}
    failed = {"status": "FAILED", "reason": "PARSE_FAILED", "value": None}
    changed = {"type": "ATTRIBUTE_CHANGED", "name": "x", "fields": ["value", "status"]}
    assert drift_cause(changed, answered, other) == "agent"
    assert drift_cause(changed, blind, answered) == "visibility"
    assert drift_cause(changed, answered, blind) == "visibility"
    assert drift_cause(changed, failed, answered) == "visibility"
    qualifiers = {"type": "ATTRIBUTE_CHANGED", "name": "x", "fields": ["status"]}
    assert drift_cause(qualifiers, {"status": "PARTIAL", "value": ["a"]}, answered) == "visibility"
    source = {"type": "SOURCE_CHANGED", "name": "image", "fields": ["reached"]}
    assert drift_cause(source, {"attempted": True, "reached": False}, {"attempted": True, "reached": True}) == "visibility"
    for kind in ("ATTRIBUTE_ADDED", "ATTRIBUTE_REMOVED", "SOURCE_ADDED", "AGENT_CHANGED", "ATTESTATION_CHANGED"):
        assert drift_cause({"type": kind, "name": "x", "fields": []}, blind, answered) == "agent"
    for field in ("authored_by", "attestation_ref"):
        moved = {"type": "ATTRIBUTE_CHANGED", "name": "x", "fields": [field]}
        assert drift_cause(moved, answered, answered) == "agent"
