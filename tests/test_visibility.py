"""What datRail couldn't see for one ASP: `raildash.visibility` and its route."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from raildash import app as app_module
from raildash.asp import bundle_problems, parse_bundle
from raildash.store import Store
from raildash.visibility import NOT_COLLECTED, REASON_TEXT, reason_text, visibility_gaps

FIXTURES = Path(__file__).parent / "fixtures"
V1_FIXTURE = FIXTURES / "evidence-bundle-v1.json"
V2_FIXTURE = FIXTURES / "evidence-bundle-v2-two-agents.json"


def test_v1_gaps_are_every_blind_failed_or_partial_attribute_in_name_order():
    bundle = parse_bundle(V1_FIXTURE.read_bytes())
    bundle["attributes"]["user"].update(status="FAILED", reason="PARSE_FAILED")
    del bundle["attributes"]["user"]["note"]

    gaps = visibility_gaps(bundle)

    expected = sorted(
        name for name, attribute in bundle["attributes"].items()
        if attribute["status"] in {"BLIND", "FAILED", "PARTIAL"}
    )
    assert [gap["attribute"] for gap in gaps] == expected
    assert "container_identity" not in expected  # ANSWERED
    assert "declared_destinations" not in expected  # ABSENT
    assert gaps[0] == {
        "attribute": "approval_policy",
        "scope": None,
        "agent_key": None,
        "discovery_status": None,
        "status": "BLIND",
        "reason": "GATEWAY_MANAGED",
        "reason_text": "the agent's own config doesn't state it; something outside the agent, such as a gateway, may manage it",
        "tier": "declared",
        "note": bundle["attributes"]["approval_policy"]["note"],
    }
    user = next(gap for gap in gaps if gap["attribute"] == "user")
    assert (user["status"], user["reason"], user["note"]) == ("FAILED", "PARSE_FAILED", None)


def test_v2_gaps_are_scoped_sandbox_first_then_agents_in_key_order():
    bundle = parse_bundle(V2_FIXTURE.read_bytes())
    image = bundle["sandbox"]["attributes"]["image_digest"]
    image.update(status="BLIND", reason="NO_SOURCE_ACCESS", value=None)
    image.pop("authored_by", None)
    executor, planner = sorted(bundle["agents"], key=lambda agent: agent["agent_key"])
    partial = copy.deepcopy(executor["attributes"]["model_name"])
    partial.update(status="PARTIAL", note="one of two configs read")
    planner.update(discovery_status="available", attributes={"model_name": partial})
    # A TEMPLATED attribute is an answer, not a gap.
    executor["attributes"]["model_name"]["status"] = "TEMPLATED"
    assert bundle_problems(bundle) == []

    gaps = visibility_gaps(bundle)

    assert [(gap["scope"], gap["agent_key"], gap["attribute"], gap["status"]) for gap in gaps] == [
        ("sandbox", None, "image_digest", "BLIND"),
        ("agent", "planner", "model_name", "PARTIAL"),
    ]
    assert gaps[0]["reason"] == "NO_SOURCE_ACCESS"
    assert gaps[1]["reason"] is None
    assert gaps[1]["note"] == "one of two configs read"


def test_every_reason_code_the_schemas_list_has_words_and_an_unknown_one_stays_a_code():
    schemas = Path(app_module.__file__).parent / "schemas"
    codes = set()
    for version in (1, 2):
        schema = json.loads((schemas / f"evidence-bundle-v{version}.schema.json").read_text())
        codes |= set(schema["$defs"]["reason"]["enum"])
    assert codes == set(REASON_TEXT)
    assert reason_text("SOMETHING_NEW") == "SOMETHING_NEW"
    assert reason_text(None) is None


def test_an_agent_railmon_couldnt_find_is_a_gap_of_its_own():
    bundle = parse_bundle(V2_FIXTURE.read_bytes())
    executor, planner = bundle["agents"]
    # RailMon writes a manifest agent it didn't find with no attributes.
    assert (planner["discovery_status"], planner["attributes"]) == ("not_found", {})

    assert visibility_gaps(bundle) == [{
        "attribute": None,
        "scope": "agent",
        "agent_key": "planner",
        "discovery_status": "not_found",
        "status": None,
        "reason": None,
        "reason_text": "RailMon couldn't find this agent, so none of its attributes were collected",
        "tier": None,
        "note": None,
    }]
    planner["discovery_status"] = "ambiguous"
    assert visibility_gaps(bundle)[0]["reason_text"] == (
        "RailMon couldn't tell which process is this agent, so none of its attributes were collected"
    )


def answered_v2_bundle() -> dict:
    """The v2 fixture with its not_found agent found: every attribute answered."""
    bundle = parse_bundle(V2_FIXTURE.read_bytes())
    bundle["agents"][1]["discovery_status"] = "available"
    assert bundle_problems(bundle) == []
    return bundle


def test_an_all_answered_bundle_has_no_gaps():
    assert visibility_gaps(answered_v2_bundle()) == []


@pytest.fixture()
def client(tmp_path, monkeypatch):
    store = Store(tmp_path / "test.db")
    monkeypatch.setattr(app_module, "store", store)
    yield TestClient(app_module.app)
    store.close()


def auth():
    return {"X-RailDash-Token": app_module.LOCAL_TOKEN}


def test_route_is_token_gated_read_only_and_404s_an_unknown_asp(client):
    raw = V1_FIXTURE.read_bytes()
    loaded = client.post("/v1/evidence-bundles", content=raw, headers=auth()).json()
    path = f"/api/asps/{loaded['asp_id']}/visibility"

    assert client.get(path).status_code == 403
    assert client.get(path, headers={"X-RailDash-Token": "wrong"}).status_code == 403
    assert client.get("/api/asps/asp-does-not-exist/visibility", headers=auth()).status_code == 404

    res = client.get(path, headers=auth())
    assert res.status_code == 200
    body = res.json()
    assert body["gaps"] == visibility_gaps(parse_bundle(raw))
    assert body["not_collected"] == list(NOT_COLLECTED)
    raw_after = client.get(f"/api/asps/{loaded['asp_id']}/raw", headers=auth()).content
    assert raw_after == raw
    assert json.loads(raw_after)["bundle_id"] == "bnd-fixture-001"
