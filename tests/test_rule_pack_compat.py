"""DR-367: a baseline stays comparable across a rule pack RailMon declared comparable.

Each case of the design's §4 and §5 (railxia/docs
design/2026-12-09-additive-rule-packs, as revised on docs#216): a bundle under
pack C that declares `rule_pack_compatible_from` F is compared with a baseline
under pack B when F <= B < C and the bundle versions match. What both bundles
carry is compared; an attribute or source the baseline carries in no scope is
the pack's, and an item field no baseline item carries is left out. Anything
else is CONTRACT_MISMATCH as before, and a comparison within one pack is
unchanged.
"""

from __future__ import annotations

import copy
import json

import pytest
from jsonschema.exceptions import ValidationError

from raildash.asp import BUNDLE_VERSION_V2, compare_alignment, parse_bundle, rule_pack_comparable
from raildash.guardrail import _seeded_fields
from raildash.store import Store
from test_asp import BASELINE_RAW, _v2_bundle, alignment, bundle, raw, validate

ITEMS = "pack_items"
NEW_ATTRIBUTE = "pack_added_attribute"


def _answered(value: object) -> dict:
    return {"value": value, "status": "ANSWERED", "tier": "observed", "authored_by": "none"}


def _baseline(pack: int = 1) -> dict:
    value = bundle()
    value["rule_pack_version"] = pack
    value["attributes"][ITEMS] = _answered([{"name": "a"}, {"name": "b"}])
    return value


def _current(baseline: dict, pack: int, compatible_from: int | None) -> dict:
    value = copy.deepcopy(baseline)
    value["bundle_id"] = "bnd-fixture-next-pack"
    value["rule_pack_version"] = pack
    if compatible_from is not None:
        value["rule_pack_compatible_from"] = compatible_from
    return value


def _additive(value: dict) -> dict:
    """Add an attribute, a source and an item field, as a newer pack would."""
    value["attributes"][NEW_ATTRIBUTE] = _answered(True)
    value["attributes"][ITEMS]["value"] = [
        {**item, "scope": "read"} for item in value["attributes"][ITEMS]["value"]
    ]
    value["inputs_attempted"]["file_content"] = {"attempted": True, "reached": True}
    return value


def _compare(baseline: dict, current: dict) -> dict:
    baseline_raw = raw(baseline)
    return compare_alignment(
        alignment(baseline_raw, rule_pack_version=baseline["rule_pack_version"]),
        baseline_raw,
        raw(current),
    )


def test_an_additive_pack_is_compared_and_what_only_it_carries_is_not_drift():
    baseline = _baseline(24)
    current = _additive(_current(baseline, 25, 24))
    result = _compare(baseline, current)
    validate("drift-result-v5.schema.json", result)
    assert result["drift_contract_version"] == 5
    assert result["comparable"] is True
    assert result["has_drift"] is False
    assert result["rule_packs"] == {
        "baseline": 24,
        "current": 25,
        "added": {
            "attributes": [NEW_ATTRIBUTE],
            "sources": ["file_content"],
            "item_fields": {ITEMS: ["scope"]},
        },
    }
    # The item field is left out of the newer side, so `pack_items` is no change.
    assert result["changes"] == [
        {"type": "ATTRIBUTE_ADDED", "name": NEW_ATTRIBUTE, "fields": [], "pack_changed": True},
        {"type": "SOURCE_ADDED", "name": "file_content", "fields": [], "pack_changed": True},
    ]


def test_everything_both_carry_is_compared_as_within_one_pack():
    baseline = _baseline(24)
    current = _additive(_current(baseline, 25, 24))
    # An item's own value changed and an attribute is gone from the newer
    # side: drift as within one pack.
    current["attributes"][ITEMS]["value"][0]["name"] = "changed"
    current["attributes"].pop("approval_policy")
    result = _compare(baseline, current)
    validate("drift-result-v5.schema.json", result)
    assert result["has_drift"] is True
    assert result["changes"] == [
        {"type": "ATTRIBUTE_REMOVED", "name": "approval_policy", "fields": []},
        {"type": "ATTRIBUTE_ADDED", "name": NEW_ATTRIBUTE, "fields": [], "pack_changed": True},
        {"type": "ATTRIBUTE_CHANGED", "name": ITEMS, "fields": ["value"]},
        {"type": "SOURCE_ADDED", "name": "file_content", "fields": [], "pack_changed": True},
    ]


def test_an_attribute_the_baseline_carries_is_compared_whatever_its_status():
    # BLIND with NOT_COLLECTED_BY_PACK is also a scan-time reason (tool_schemas with only
    # stdio servers), so an answer appearing in it is drift, not the pack's.
    baseline = _baseline(24)
    baseline["attributes"][NEW_ATTRIBUTE] = {
        "value": None, "status": "BLIND", "reason": "NOT_COLLECTED_BY_PACK", "tier": "observed",
    }
    current = _additive(_current(baseline, 25, 24))
    result = _compare(baseline, current)
    assert result["has_drift"] is True
    assert result["rule_packs"]["added"]["attributes"] == []
    assert {"type": "ATTRIBUTE_CHANGED", "name": NEW_ATTRIBUTE} == {
        key: value for key, value in result["changes"][0].items() if key in ("type", "name")
    }
    assert "pack_changed" not in result["changes"][0]


def test_a_source_the_baseline_carries_is_compared():
    baseline = _baseline(24)
    baseline["inputs_attempted"]["file_content"] = {
        "attempted": False, "reason": "NO_SOURCE_ACCESS",
    }
    current = _additive(_current(baseline, 25, 24))
    result = _compare(baseline, current)
    assert result["has_drift"] is True
    assert result["rule_packs"]["added"]["sources"] == []
    assert [c for c in result["changes"] if c["name"] == "file_content"][0]["type"] == "SOURCE_CHANGED"


def test_an_item_field_some_baseline_item_carries_is_compared():
    baseline = _baseline(24)
    baseline["attributes"][ITEMS]["value"][0]["scope"] = "read"
    current = _current(baseline, 25, 24)
    current["attributes"][ITEMS]["value"][1]["scope"] = "write"
    result = _compare(baseline, current)
    assert result["rule_packs"]["added"]["item_fields"] == {}
    assert result["changes"] == [{"type": "ATTRIBUTE_CHANGED", "name": ITEMS, "fields": ["value"]}]


def test_items_of_an_attribute_with_no_baseline_item_are_compared_whole():
    # No baseline item to read the fields from: a new item is drift with all
    # its fields, not a field the pack added.
    baseline = _baseline(24)
    baseline["attributes"][ITEMS]["value"] = []
    current = _current(baseline, 25, 24)
    current["attributes"][ITEMS]["value"] = [{"name": "c", "scope": "read"}]
    result = _compare(baseline, current)
    assert result["rule_packs"]["added"]["item_fields"] == {}
    assert result["has_drift"] is True
    assert result["changes"] == [{"type": "ATTRIBUTE_CHANGED", "name": ITEMS, "fields": ["value"]}]


def test_an_attribute_gone_from_the_newer_side_is_drift():
    baseline = _baseline(24)
    baseline["attributes"][NEW_ATTRIBUTE] = _answered(True)
    current = _current(baseline, 25, 24)
    current["attributes"].pop(NEW_ATTRIBUTE)
    result = _compare(baseline, current)
    assert result["has_drift"] is True
    assert result["changes"] == [{"type": "ATTRIBUTE_REMOVED", "name": NEW_ATTRIBUTE, "fields": []}]


@pytest.mark.parametrize(
    ("baseline_pack", "pack", "compatible_from"),
    [
        # A breaking bump: the newer pack is compatible only from itself, or
        # from a pack after the baseline's.
        (24, 25, 25),
        (23, 25, 24),
        # Missing.
        (24, 25, None),
        # A downgrade, even one that claims to be compatible.
        (25, 24, 24),
        (25, 24, 1),
    ],
)
def test_any_other_pack_difference_is_a_contract_mismatch(baseline_pack, pack, compatible_from):
    baseline = _baseline(baseline_pack)
    result = _compare(baseline, _additive(_current(baseline, pack, compatible_from)))
    validate("drift-result-v3.schema.json", result)
    assert result == {
        "drift_contract_version": 3,
        "spelling_version": result["spelling_version"],
        "comparable": False,
        "has_drift": None,
        "reason": "CONTRACT_MISMATCH",
        "change_count": 0,
        "changes": [],
        "truncated": False,
    }


def test_a_malformed_declaration_is_never_read_as_compatible():
    # The vendored schema refuses each of these at ingest, so they never reach
    # a comparison; the reader refuses them on its own all the same.
    assert rule_pack_comparable(24, {"rule_pack_version": 25, "rule_pack_compatible_from": 24})
    for compatible_from in (None, 0, "24", 24.0, True):
        assert not rule_pack_comparable(
            24, {"rule_pack_version": 25, "rule_pack_compatible_from": compatible_from}
        )
    for pack in (None, "25", 25.0, True):
        assert not rule_pack_comparable(24, {"rule_pack_version": pack, "rule_pack_compatible_from": 24})


@pytest.mark.parametrize("version", [1, 2])
def test_the_schemas_take_the_field_and_refuse_a_malformed_one(version):
    name = f"evidence-bundle-v{version}.schema.json"
    value = _v2_bundle() if version == 2 else bundle()
    validate(name, {**value, "rule_pack_compatible_from": 1})
    for field, bad in (
        ("rule_pack_compatible_from", 0),
        ("rule_pack_compatible_from", "1"),
        # The first version's per-name list is gone; nothing writes it.
        ("rule_pack_added", {"attributes": {}, "sources": {}, "item_fields": {}}),
    ):
        with pytest.raises(ValidationError):
            validate(name, {**value, field: bad})


def test_a_bundle_version_change_is_a_mismatch_even_when_declared_compatible():
    baseline = _baseline(24)
    current = _v2_bundle()
    current["rule_pack_version"] = 25
    current["rule_pack_compatible_from"] = 24
    result = _compare(baseline, current)
    assert (result["drift_contract_version"], result["reason"]) == (3, "CONTRACT_MISMATCH")


def test_within_one_pack_the_result_is_unchanged_byte_for_byte():
    baseline = _baseline(24)
    plain = copy.deepcopy(baseline)
    plain["attributes"][ITEMS]["value"][0]["scope"] = "read"
    declared = _current(plain, 24, 20)
    without = _compare(baseline, plain)
    with_field = _compare(baseline, declared)
    validate("drift-result-v3.schema.json", with_field)
    assert json.dumps(with_field).encode() == json.dumps(without).encode()
    assert list(with_field) == [
        "drift_contract_version", "spelling_version", "comparable", "has_drift",
        "reason", "change_count", "changes", "truncated",
    ]
    # Within one pack an added item field is drift, as before DR-367.
    assert with_field["changes"] == [{"type": "ATTRIBUTE_CHANGED", "name": ITEMS, "fields": ["value"]}]
    assert compare_alignment(alignment(), BASELINE_RAW, BASELINE_RAW)["drift_contract_version"] == 3


def test_a_v2_collection_across_packs_emits_contract_v6_scope_by_scope():
    baseline = _v2_bundle()
    baseline["rule_pack_version"] = 24
    baseline["agents"][0]["attributes"][ITEMS] = _answered([{"name": "a"}])
    current = copy.deepcopy(baseline)
    current["bundle_id"] = "bnd-fixture-v2-next-pack"
    current["rule_pack_version"] = 25
    current["rule_pack_compatible_from"] = 24
    agent = current["agents"][0]
    agent["attributes"][NEW_ATTRIBUTE] = _answered(True)
    agent["attributes"][ITEMS]["value"][0]["scope"] = "read"
    # _v2_bundle's two scopes share one inputs_attempted dict; add to one.
    current["sandbox"]["inputs_attempted"] = {
        **current["sandbox"]["inputs_attempted"],
        "file_content": {"attempted": True, "reached": True},
    }
    result = _compare(baseline, current)
    validate("drift-result-v6.schema.json", result)
    assert result["drift_contract_version"] == 6
    assert result["has_drift"] is False
    assert result["rule_packs"]["added"] == {
        "attributes": [NEW_ATTRIBUTE], "sources": ["file_content"], "item_fields": {ITEMS: ["scope"]},
    }
    assert result["changes"] == [
        {"agent_key": None, "type": "SOURCE_ADDED", "name": "file_content", "fields": [],
         "pack_changed": True},
        {"agent_key": "executor", "type": "ATTRIBUTE_ADDED", "name": NEW_ATTRIBUTE, "fields": [],
         "pack_changed": True},
    ]


def test_a_v2_attribute_another_baseline_scope_carries_is_drift():
    # Carried in the baseline's sandbox scope, so not new to the pack: its
    # appearance in an agent scope is drift there.
    baseline = _v2_bundle()
    baseline["rule_pack_version"] = 24
    baseline["sandbox"]["attributes"] = {
        **baseline["sandbox"]["attributes"], NEW_ATTRIBUTE: _answered(True),
    }
    current = copy.deepcopy(baseline)
    current["bundle_id"] = "bnd-fixture-v2-next-pack"
    current["rule_pack_version"] = 25
    current["rule_pack_compatible_from"] = 24
    current["agents"][0]["attributes"][NEW_ATTRIBUTE] = _answered(True)
    result = _compare(baseline, current)
    assert result["has_drift"] is True
    assert result["rule_packs"]["added"]["attributes"] == []
    assert result["changes"] == [
        {"agent_key": "executor", "type": "ATTRIBUTE_ADDED", "name": NEW_ATTRIBUTE, "fields": []},
    ]


def test_a_v2_agent_the_baseline_did_not_find_says_nothing_about_the_pack():
    # RailMon writes a not_found agent with no attributes. Found later, its
    # attributes are the agent's drift, not names the pack added.
    baseline = _v2_bundle()
    baseline["rule_pack_version"] = 24
    agent = baseline["agents"][0]
    names = sorted(agent["attributes"])
    agent["discovery_status"] = "not_found"
    agent["attributes"] = {}
    current = _v2_bundle()
    current["bundle_id"] = "bnd-fixture-v2-next-pack"
    current["rule_pack_version"] = 25
    current["rule_pack_compatible_from"] = 24
    result = _compare(baseline, current)
    validate("drift-result-v6.schema.json", result)
    assert result["has_drift"] is True
    assert result["rule_packs"]["added"]["attributes"] == []
    added = [c for c in result["changes"] if c["type"] == "ATTRIBUTE_ADDED"]
    assert sorted(c["name"] for c in added) == names
    assert not any(c.get("pack_changed") for c in result["changes"])


@pytest.mark.parametrize(
    ("source", "read"),
    [
        (None, False),
        ({"attempted": False, "reason": "NOT_ATTEMPTED"}, False),
        ({"attempted": True, "reached": False, "reason": "NO_SOURCE_ACCESS"}, True),
        ({"attempted": True, "reached": True}, True),
    ],
)
def test_the_guardrail_reads_file_content_as_on_only_when_attempted(source, read):
    # RailMon will write file_content with its setting off too (docs#216 §6
    # step 2), so its presence alone no longer means the contents were read.
    inputs = {} if source is None else {"file_content": source}
    seeded = _seeded_fields({"inputs_attempted": inputs}, {"status": "ANSWERED", "value": []})
    assert (seeded is not None) is read


def test_the_store_keeps_an_across_pack_result_aligned_and_explains_it(tmp_path):
    store = Store(tmp_path / "raildash.db")
    try:
        baseline = _baseline(24)
        loaded = store.load_asp(raw(baseline))
        version = store.lock_alignment(loaded["asp_id"], "v1.0")
        store.switch_alignment(version["alignment_version_id"])
        current = _additive(_current(baseline, 25, 24))
        next_asp = store.load_asp(raw(current))
        state = store.asp_state(next_asp["asp_id"])
        assert state["state"] == "ALIGNED"
        assert state["drift"]["rule_packs"]["current"] == 25
        page = store.drift_page(next_asp["asp_id"])
        assert page["rule_packs"]["baseline"] == 24
        explained = store.drift_explained(next_asp["asp_id"])
        assert explained["rule_packs"] == state["drift"]["rule_packs"]
        assert explained["cause_counts"] == {"agent": 0, "visibility": 0, "pack": 2}
        assert [change["cause"] for change in explained["changes"]] == ["pack", "pack"]
        assert parse_bundle(store.asp_exact_bytes(next_asp["asp_id"]))["rule_pack_compatible_from"] == 24
    finally:
        store.close()


@pytest.mark.parametrize("scope", ["sandbox", "agent"])
def test_a_v2_bundle_reads_file_content_from_its_scopes(scope):
    # v2 keeps inputs_attempted per scope, with none at the top level.
    source = {"attempted": True, "reached": True}
    sandbox = {"inputs_attempted": {"file_content": source} if scope == "sandbox" else {}}
    agent = {"agent_key": "a", "inputs_attempted": {"file_content": source} if scope == "agent" else {}}
    bundle = {"bundle_version": BUNDLE_VERSION_V2, "sandbox": sandbox, "agents": [agent]}
    assert _seeded_fields(bundle, {"status": "ANSWERED", "value": []}) == []


def test_a_v2_bundle_with_file_content_off_seeds_no_fields():
    off = {"inputs_attempted": {"file_content": {"attempted": False, "reason": "NOT_ATTEMPTED"}}}
    bundle = {"bundle_version": BUNDLE_VERSION_V2, "sandbox": off, "agents": [{"agent_key": "a", **off}]}
    assert _seeded_fields(bundle, {"status": "ANSWERED", "value": []}) is None
