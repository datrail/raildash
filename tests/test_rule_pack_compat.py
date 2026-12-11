"""DR-367: a baseline stays comparable across a rule pack RailMon declared additive.

Each case of the design's §4 and §5 (railxia/docs
design/2026-12-09-additive-rule-packs): a bundle under pack C that declares
`rule_pack_compatible_from` F is compared with a baseline under pack B when
F <= B < C and the bundle versions match; anything else is CONTRACT_MISMATCH
as before, and a comparison within one pack is unchanged.
"""

from __future__ import annotations

import copy
import json

import pytest
from jsonschema.exceptions import ValidationError

from raildash.asp import compare_alignment, parse_bundle, rule_pack_additions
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


def _added(attributes=None, sources=None, item_fields=None) -> dict:
    return {
        "attributes": attributes or {},
        "sources": sources or {},
        "item_fields": item_fields or {},
    }


def _current(baseline: dict, pack: int, compatible_from: int | None, added: dict | None) -> dict:
    value = copy.deepcopy(baseline)
    value["bundle_id"] = "bnd-fixture-next-pack"
    value["rule_pack_version"] = pack
    if compatible_from is not None:
        value["rule_pack_compatible_from"] = compatible_from
    if added is not None:
        value["rule_pack_added"] = added
    return value


def _additive(value: dict, *, pack: int) -> dict:
    """Add an attribute, a source and an item field, as pack `pack` would."""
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


def test_an_additive_pack_is_compared_and_what_it_added_is_not_drift():
    baseline = _baseline(24)
    current = _additive(
        _current(
            baseline, 25, 24,
            _added({NEW_ATTRIBUTE: 25}, {"file_content": 25}, {ITEMS: {"scope": 25}}),
        ),
        pack=25,
    )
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
    # The item field is left out of both sides, so `pack_items` is no change.
    assert result["changes"] == [
        {"type": "ATTRIBUTE_ADDED", "name": NEW_ATTRIBUTE, "fields": [], "pack_changed": True},
        {"type": "SOURCE_ADDED", "name": "file_content", "fields": [], "pack_changed": True},
    ]


def test_everything_else_across_packs_is_compared_as_within_one_pack():
    baseline = _baseline(24)
    current = _additive(
        _current(baseline, 25, 24, _added({NEW_ATTRIBUTE: 25}, {}, {ITEMS: {"scope": 25}})),
        pack=25,
    )
    # An item's own value changed, an unnamed attribute appeared, a named one
    # is gone from the newer side: all drift as within one pack.
    current["attributes"][ITEMS]["value"][0]["name"] = "changed"
    current["attributes"]["unnamed_attribute"] = _answered(1)
    current["attributes"].pop("approval_policy")
    current["inputs_attempted"]["file_content"] = {"attempted": True, "reached": True}
    result = _compare(baseline, current)
    validate("drift-result-v5.schema.json", result)
    assert result["has_drift"] is True
    assert result["changes"] == [
        {"type": "ATTRIBUTE_REMOVED", "name": "approval_policy", "fields": []},
        {"type": "ATTRIBUTE_ADDED", "name": NEW_ATTRIBUTE, "fields": [], "pack_changed": True},
        {"type": "ATTRIBUTE_ADDED", "name": "unnamed_attribute", "fields": []},
        {"type": "ATTRIBUTE_CHANGED", "name": ITEMS, "fields": ["value"]},
        # Not named by an applying entry: drift as before.
        {"type": "SOURCE_ADDED", "name": "file_content", "fields": []},
    ]


def test_a_named_attribute_gone_from_the_newer_side_is_drift():
    baseline = _baseline(24)
    baseline["attributes"][NEW_ATTRIBUTE] = _answered(True)
    current = _current(baseline, 25, 24, _added({NEW_ATTRIBUTE: 25}))
    current["attributes"].pop(NEW_ATTRIBUTE)
    result = _compare(baseline, current)
    assert result["has_drift"] is True
    assert result["changes"] == [{"type": "ATTRIBUTE_REMOVED", "name": NEW_ATTRIBUTE, "fields": []}]


def test_a_name_the_baselines_pack_already_had_still_drifts():
    # Added in 24, which the baseline already ran: a later upgrade to 26
    # never hides a change in it. Only pack 25's and 26's additions apply.
    baseline = _baseline(24)
    current = _additive(
        _current(
            baseline, 26, 23,
            _added({NEW_ATTRIBUTE: 24}, {"file_content": 26}, {ITEMS: {"scope": 24}}),
        ),
        pack=26,
    )
    result = _compare(baseline, current)
    validate("drift-result-v5.schema.json", result)
    assert result["has_drift"] is True
    assert result["rule_packs"]["added"] == {
        "attributes": [], "sources": ["file_content"], "item_fields": {},
    }
    assert result["changes"] == [
        {"type": "ATTRIBUTE_ADDED", "name": NEW_ATTRIBUTE, "fields": []},
        {"type": "ATTRIBUTE_CHANGED", "name": ITEMS, "fields": ["value"]},
        {"type": "SOURCE_ADDED", "name": "file_content", "fields": [], "pack_changed": True},
    ]


@pytest.mark.parametrize(
    ("baseline_pack", "pack", "compatible_from", "added"),
    [
        # A breaking bump: the newer pack is compatible only from itself, or
        # from a pack after the baseline's.
        (24, 25, 25, _added()),
        (23, 25, 24, _added()),
        # Missing: neither field, or only one of them.
        (24, 25, None, None),
        (24, 25, 24, None),
        (24, 25, None, _added()),
        # Malformed beyond what the schema checks: an entry from a pack the
        # bundle isn't on yet, or from before compatible_from.
        (24, 25, 24, _added({NEW_ATTRIBUTE: 26})),
        (24, 25, 23, _added(item_fields={ITEMS: {"scope": 23}})),
        # A downgrade, even one that claims to be compatible.
        (25, 24, 24, _added()),
        (25, 24, 1, _added()),
    ],
)
def test_any_other_pack_difference_is_a_contract_mismatch(baseline_pack, pack, compatible_from, added):
    baseline = _baseline(baseline_pack)
    result = _compare(baseline, _additive(_current(baseline, pack, compatible_from, added), pack=pack))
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


@pytest.mark.parametrize(
    "declared",
    [
        "x",
        {"attributes": {}, "sources": {}},
        {"attributes": {}, "sources": {}, "item_fields": {}, "values": {}},
        {"attributes": {"a": "25"}, "sources": {}, "item_fields": {}},
        {"attributes": {"a": True}, "sources": {}, "item_fields": {}},
        {"attributes": {"": 25}, "sources": {}, "item_fields": {}},
        {"attributes": {}, "sources": {}, "item_fields": {"a": 25}},
        {"attributes": [], "sources": {}, "item_fields": {}},
    ],
)
def test_a_malformed_declaration_is_never_read_as_compatible(declared):
    # The vendored schema refuses each of these at ingest, so they never reach
    # a comparison; the reader refuses them on its own all the same.
    current = {"rule_pack_version": 25, "rule_pack_compatible_from": 24, "rule_pack_added": declared}
    assert rule_pack_additions(24, current) is None
    for compatible_from in (0, "24", 24.0, True):
        assert rule_pack_additions(24, {**current, "rule_pack_compatible_from": compatible_from,
                                        "rule_pack_added": _added()}) is None


@pytest.mark.parametrize("version", [1, 2])
def test_the_schemas_take_both_fields_and_refuse_a_malformed_one(version):
    name = f"evidence-bundle-v{version}.schema.json"
    value = _v2_bundle() if version == 2 else bundle()
    declared = _added({"a": 2}, {"file_content": 2}, {"b": {"c": 2}})
    validate(name, {**value, "rule_pack_compatible_from": 1, "rule_pack_added": declared})
    for field, bad in (
        ("rule_pack_compatible_from", 0),
        ("rule_pack_compatible_from", "1"),
        ("rule_pack_added", {"attributes": {}, "sources": {}}),
        ("rule_pack_added", _added({"a": 0})),
        ("rule_pack_added", _added(item_fields={"b": 2})),
    ):
        with pytest.raises(ValidationError):
            validate(name, {**value, field: bad})


def test_a_bundle_version_change_is_a_mismatch_even_when_declared_compatible():
    baseline = _baseline(24)
    current = _v2_bundle()
    current["rule_pack_version"] = 25
    current["rule_pack_compatible_from"] = 24
    current["rule_pack_added"] = _added()
    result = _compare(baseline, current)
    assert (result["drift_contract_version"], result["reason"]) == (3, "CONTRACT_MISMATCH")


def test_within_one_pack_the_result_is_unchanged_byte_for_byte():
    baseline = _baseline(24)
    plain = copy.deepcopy(baseline)
    plain["attributes"][ITEMS]["value"][0]["scope"] = "read"
    declared = _current(plain, 24, 20, _added({NEW_ATTRIBUTE: 22}, {}, {ITEMS: {"scope": 22}}))
    without = _compare(baseline, plain)
    with_fields = _compare(baseline, declared)
    validate("drift-result-v3.schema.json", with_fields)
    assert json.dumps(with_fields).encode() == json.dumps(without).encode()
    assert list(with_fields) == [
        "drift_contract_version", "spelling_version", "comparable", "has_drift",
        "reason", "change_count", "changes", "truncated",
    ]
    # Within one pack an added item field is drift, as before DR-367.
    assert with_fields["changes"] == [{"type": "ATTRIBUTE_CHANGED", "name": ITEMS, "fields": ["value"]}]
    assert compare_alignment(alignment(), BASELINE_RAW, BASELINE_RAW)["drift_contract_version"] == 3


def test_a_v2_collection_across_packs_emits_contract_v6_scope_by_scope():
    baseline = _v2_bundle()
    baseline["rule_pack_version"] = 24
    baseline["agents"][0]["attributes"][ITEMS] = _answered([{"name": "a"}])
    current = copy.deepcopy(baseline)
    current["bundle_id"] = "bnd-fixture-v2-next-pack"
    current["rule_pack_version"] = 25
    current["rule_pack_compatible_from"] = 24
    current["rule_pack_added"] = _added({NEW_ATTRIBUTE: 25}, {"file_content": 25}, {ITEMS: {"scope": 25}})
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
    assert result["changes"] == [
        {"agent_key": None, "type": "SOURCE_ADDED", "name": "file_content", "fields": [],
         "pack_changed": True},
        {"agent_key": "executor", "type": "ATTRIBUTE_ADDED", "name": NEW_ATTRIBUTE, "fields": [],
         "pack_changed": True},
    ]


def test_the_store_keeps_an_across_pack_result_aligned_and_explains_it(tmp_path):
    store = Store(tmp_path / "raildash.db")
    try:
        baseline = _baseline(24)
        loaded = store.load_asp(raw(baseline))
        version = store.lock_alignment(loaded["asp_id"], "v1.0")
        store.switch_alignment(version["alignment_version_id"])
        current = _additive(
            _current(
                baseline, 25, 24,
                _added({NEW_ATTRIBUTE: 25}, {"file_content": 25}, {ITEMS: {"scope": 25}}),
            ),
            pack=25,
        )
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
