from __future__ import annotations

import copy
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from raildash.asp import parse_bundle
from raildash.cli import main
from raildash.store import Store


FIXTURE = Path(__file__).parent / "fixtures" / "evidence-bundle-v1.json"
REPO_ROOT = Path(__file__).parents[1]


def changed_bundle(*, bundle_id: str, destination: str | None = None) -> bytes:
    value = copy.deepcopy(parse_bundle(FIXTURE.read_bytes()))
    value["bundle_id"] = bundle_id
    value["collected_at"] = "2026-09-24T01:00:00Z"
    if destination is not None:
        value["attributes"]["declared_destinations"]["value"] = [destination]
    return json.dumps(value, sort_keys=True).encode()


SANDBOX_ATTRIBUTE_NAMES = ("container_identity", "image_digest", "mounts", "deployment")


def v2_bundle(*, bundle_id: str) -> bytes:
    """A v2 bundle split into sandbox/agent scope the way the real
    `compose_evidence_bundle_v2.py` composer splits its `SANDBOX_ATTRIBUTES`
    set (mirrors `tests/test_asp.py`'s own `_v2_bundle` -- duplicated rather
    than imported since neither test module imports the other)."""
    value = copy.deepcopy(parse_bundle(FIXTURE.read_bytes()))
    value["bundle_id"] = bundle_id
    value["bundle_version"] = 2
    inputs = value.pop("inputs_attempted")
    attributes = value.pop("attributes")
    sandbox_attributes = {
        name: attributes.pop(name) for name in SANDBOX_ATTRIBUTE_NAMES if name in attributes
    }
    value["sandbox"] = {"inputs_attempted": inputs, "attributes": sandbox_attributes}
    value["agents"] = [
        {
            "agent_key": "executor",
            "discovery_status": "available",
            "inputs_attempted": inputs,
            "attributes": attributes,
        },
    ]
    return json.dumps(value, sort_keys=True).encode()


def test_default_database_launch_still_uses_private_working_directory_path(tmp_path):
    environment = os.environ.copy()
    environment.pop("RAILDASH_DB", None)
    python_paths = [str(REPO_ROOT)]
    for entry in environment.get("PYTHONPATH", "").split(os.pathsep):
        if entry:
            path = Path(entry)
            python_paths.append(str(path if path.is_absolute() else REPO_ROOT / path))
    environment["PYTHONPATH"] = os.pathsep.join(python_paths)
    launched = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "from pathlib import Path; from raildash import app; "
                "print(Path(app.store.path).resolve()); app.store.close()"
            ),
        ],
        cwd=tmp_path,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )

    database = tmp_path / "raildash.db"
    assert launched.stdout.strip() == str(database)
    assert database.stat().st_mode & 0o077 == 0


def test_load_is_exact_idempotent_and_rejects_bundle_id_collision(tmp_path):
    store = Store(tmp_path / "raildash.db")
    raw = FIXTURE.read_bytes()
    first = store.load_asp(raw)
    replay = store.load_asp(raw)

    assert first["asp_id"] == replay["asp_id"]
    assert first["replayed"] is False
    assert replay["replayed"] is True
    assert store.asp_exact_bytes(first["asp_id"]) == raw

    collision = json.loads(raw)
    collision["sandbox_name"] = "different-copy"
    with pytest.raises(ValueError, match="bundle_id"):
        store.load_asp(json.dumps(collision).encode())
    store.close()


def test_replay_cannot_silently_change_an_operator_asserted_identity(tmp_path):
    value = json.loads(FIXTURE.read_bytes())
    value["attributes"]["deployment"]["value"] = {"RAIL_DEPLOYMENT": "half"}
    raw = json.dumps(value).encode()
    store = Store(tmp_path / "raildash.db")
    store.load_asp(raw, agent_key="agent-one")
    with pytest.raises(ValueError, match="different agent identity"):
        store.load_asp(raw, agent_key="agent-two")
    store.close()


def test_lock_switch_compare_and_redacted_page(tmp_path):
    store = Store(tmp_path / "raildash.db")
    baseline = store.load_asp(FIXTURE.read_bytes())
    version = store.lock_alignment(baseline["asp_id"], "v1.0")
    binding = store.switch_alignment(version["alignment_version_id"])
    current = store.load_asp(
        changed_bundle(bundle_id="bnd-custody-current", destination="private.example")
    )

    state = store.asp_state(current["asp_id"])
    assert state is not None
    assert binding["alignment_version_id"] == version["alignment_version_id"]
    assert state["state"] == "DRIFT_DETECTED"
    assert state["drift"]["has_drift"] is True
    assert "private.example" not in json.dumps(state)

    page = store.drift_page(current["asp_id"], limit=1)
    assert page is not None
    assert page["limit"] == 1
    assert len(page["changes"]) == 1
    assert "private.example" not in json.dumps(page)
    store.close()


def test_v2_bundle_is_stored_and_read_back_exactly(tmp_path):
    store = Store(tmp_path / "raildash.db")
    raw = v2_bundle(bundle_id="bnd-custody-v2")
    loaded = store.load_asp(raw)

    assert loaded["replayed"] is False
    assert store.asp_exact_bytes(loaded["asp_id"]) == raw
    assert store.asp_bundle(loaded["asp_id"])["bundle_version"] == 2

    summary = store.asp_summaries()[0]
    assert summary["asp_id"] == loaded["asp_id"]
    assert summary["contract"]["bundle_version"] == 2

    state = store.asp_state(loaded["asp_id"])
    assert state is not None
    assert state["state"] == "NO_ACTIVE_ALIGNMENT"
    store.close()


def _v2_variant(*, bundle_id: str, mutate) -> bytes:
    value = json.loads(v2_bundle(bundle_id=bundle_id))
    value["collected_at"] = "2026-09-24T04:00:00Z"
    mutate(value)
    return json.dumps(value, sort_keys=True).encode()


def _validate_drift(result: dict, version: int) -> None:
    from jsonschema import Draft202012Validator

    schema = json.loads(
        (REPO_ROOT / "raildash" / "schemas" / f"drift-result-v{version}.schema.json").read_text()
    )
    # drift_page adds its own paging fields around the stored result.
    stored = {key: value for key, value in result.items() if key in schema["properties"]}
    Draft202012Validator(schema).validate(stored)


def test_a_v2_baseline_locks_and_a_vanished_agent_is_drift(tmp_path):
    # DR-109: a multi-agent collection could be loaded but not locked, so a
    # RailMon target-manifest deployment got no drift detection at all.
    store = Store(tmp_path / "raildash.db")
    baseline = store.load_asp(v2_bundle(bundle_id="bnd-custody-v2-lock"))
    version = store.lock_alignment(baseline["asp_id"], "v1.0")
    assert version["contract"] == {"bundle_version": 2, "rule_pack_version": 1}
    store.switch_alignment(version["alignment_version_id"])
    assert store.asp_state(baseline["asp_id"])["state"] == "ALIGNED"

    replay = store.load_asp(_v2_variant(bundle_id="bnd-custody-v2-replay", mutate=lambda v: None))
    replay_drift = store.drift_page(replay["asp_id"])
    _validate_drift(replay_drift, 4)
    assert store.asp_state(replay["asp_id"])["state"] == "ALIGNED"
    assert replay_drift["drift_contract_version"] == 4

    def vanish(value: dict) -> None:
        agent = value["agents"][0]
        agent["discovery_status"] = "not_found"
        agent["attributes"] = {}

    gone = store.load_asp(_v2_variant(bundle_id="bnd-custody-v2-gone", mutate=vanish))
    assert store.asp_state(gone["asp_id"])["state"] == "DRIFT_DETECTED"
    drift = store.drift_page(gone["asp_id"])
    _validate_drift(drift, 4)
    assert drift["changes"][0] == {
        "agent_key": "executor",
        "type": "AGENT_CHANGED",
        "name": "executor",
        "fields": ["discovery_status"],
    }
    assert {c["type"] for c in drift["changes"][1:]} == {"ATTRIBUTE_REMOVED"}
    assert {c["agent_key"] for c in drift["changes"]} == {"executor"}

    explained = store.drift_explained(gone["asp_id"])
    assert explained["changes"][0]["baseline"] == {"discovery_status": "available"}
    assert explained["changes"][0]["current"] == {"discovery_status": "not_found"}
    removed = explained["changes"][1]
    assert removed["baseline"] is not None and removed["current"] is None
    store.close()


def test_a_v2_drift_names_the_scope_it_happened_in(tmp_path):
    store = Store(tmp_path / "raildash.db")
    baseline = store.load_asp(v2_bundle(bundle_id="bnd-custody-v2-scope"))
    version = store.lock_alignment(baseline["asp_id"], "v1.0")
    store.switch_alignment(version["alignment_version_id"])

    def add_sibling_and_change_mounts(value: dict) -> None:
        sibling = copy.deepcopy(value["agents"][0])
        sibling["agent_key"] = "planner"
        value["agents"].append(sibling)
        value["agents"].sort(key=lambda agent: agent["agent_key"])
        value["sandbox"]["attributes"]["mounts"]["note"] = "mounts moved"
        value["agents"][0]["attributes"]["declared_destinations"]["value"] = ["new.example"]

    current = store.load_asp(
        _v2_variant(bundle_id="bnd-custody-v2-scope-2", mutate=add_sibling_and_change_mounts)
    )
    drift = store.drift_page(current["asp_id"])
    _validate_drift(drift, 4)
    assert [(c["agent_key"], c["type"], c["name"]) for c in drift["changes"]] == [
        (None, "ATTRIBUTE_CHANGED", "mounts"),
        ("planner", "AGENT_ADDED", "planner"),
        ("executor", "ATTRIBUTE_CHANGED", "declared_destinations"),
    ]
    explained = store.drift_explained(current["asp_id"])["changes"]
    assert explained[0]["current"]["note"] == "mounts moved"
    assert explained[1]["baseline"] is None
    assert explained[1]["current"] == {"discovery_status": "available"}
    assert explained[2]["baseline"]["value"] != ["new.example"]
    assert explained[2]["current"]["value"] == ["new.example"]
    store.close()


def test_a_lock_refuses_an_identity_every_later_compare_would_reject(tmp_path, monkeypatch):
    # Defence in depth: ingest validates identity, but a stored identity that
    # alignment_problems rejects would fail every later ingest for it.
    import raildash.store as store_module

    monkeypatch.setattr(
        store_module,
        "resolve_identity",
        lambda bundle, agent_key=None, **_: {"kind": "local_agent_keys", "value": ["executor\n"]},
    )
    store = Store(tmp_path / "raildash.db")
    loaded = store.load_asp(v2_bundle(bundle_id="bnd-custody-v2-bad-identity"))
    with pytest.raises(ValueError, match="cannot be locked as a baseline"):
        store.lock_alignment(loaded["asp_id"], "v1.0")
    store.close()


def test_a_v2_bundle_against_a_v1_baseline_is_not_comparable(tmp_path):
    # Same deployment identity, different evidence shape: comparing would
    # report every attribute as moved between scopes, so it is refused.
    # The v1 baseline is locked while the sandbox is still single-agent, so
    # it is filed under its deployment identity, which the v2 collection
    # shares. (Once the sandbox has v2 history, a keyed v1 bundle files
    # under its key instead, DR-243, so it never meets the v2 baseline.)
    store = Store(tmp_path / "raildash.db")
    baseline = store.load_asp(changed_bundle(bundle_id="bnd-custody-v1-before-v2"))
    version = store.lock_alignment(baseline["asp_id"], "v1.0")
    store.switch_alignment(version["alignment_version_id"])
    current = store.load_asp(v2_bundle(bundle_id="bnd-custody-v2-mixed"))
    assert current["agent_identity"] == baseline["agent_identity"]
    drift = store.drift_page(current["asp_id"])
    _validate_drift(drift, 3)  # the baseline's contract decides the version
    assert drift["comparable"] is False
    assert drift["reason"] == "CONTRACT_MISMATCH"
    store.close()


def test_switch_recomputes_latest_asp_against_the_new_active_version(tmp_path):
    store = Store(tmp_path / "raildash.db")
    first = store.load_asp(FIXTURE.read_bytes())
    first_version = store.lock_alignment(first["asp_id"], "v1.0")
    store.switch_alignment(first_version["alignment_version_id"])
    changed = store.load_asp(
        changed_bundle(bundle_id="bnd-switch-current", destination="changed.example")
    )
    assert store.asp_state(changed["asp_id"])["state"] == "DRIFT_DETECTED"

    changed_version = store.lock_alignment(changed["asp_id"], "v2.0")
    store.switch_alignment(changed_version["alignment_version_id"])
    assert store.asp_state(changed["asp_id"])["state"] == "ALIGNED"
    assert store.drift_page(changed["asp_id"])["has_drift"] is False

    store.switch_alignment(first_version["alignment_version_id"])
    assert store.asp_state(changed["asp_id"])["state"] == "DRIFT_DETECTED"
    assert store.drift_detail(changed["asp_id"])["alignment_version_id"] == (
        first_version["alignment_version_id"]
    )
    store.close()


def test_drift_page_distinguishes_retained_detail_from_total_changes(tmp_path):
    store = Store(tmp_path / "raildash.db")
    baseline = store.load_asp(FIXTURE.read_bytes())
    version = store.lock_alignment(baseline["asp_id"], "v1.0")
    store.switch_alignment(version["alignment_version_id"])
    value = json.loads(FIXTURE.read_bytes())
    value["bundle_id"] = "bnd-truncated-detail"
    value["collected_at"] = "2026-09-24T03:00:00Z"
    for index in range(501):
        value["attributes"][f"added_{index:03d}"] = {
            "value": index,
            "status": "ANSWERED",
            "tier": "observed",
            "authored_by": "none",
        }
    current = store.load_asp(json.dumps(value).encode())

    page = store.drift_page(current["asp_id"], limit=20, offset=500)
    assert page["change_count"] == 501
    assert page["available_change_count"] == 500
    assert page["changes"] == []
    assert page["truncated"] is True
    store.close()


def test_alignment_and_locked_asp_are_immutable(tmp_path):
    path = tmp_path / "raildash.db"
    store = Store(path)
    asp = store.load_asp(FIXTURE.read_bytes())
    version = store.lock_alignment(asp["asp_id"], "v1.0")

    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        store._db.execute("UPDATE asps SET host_id = 'changed'")
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        store._db.execute("DELETE FROM asps WHERE asp_id = ?", (asp["asp_id"],))
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        store._db.execute(
            "UPDATE alignment_versions SET version = 'v2.0' WHERE alignment_version_id = ?",
            (version["alignment_version_id"],),
        )
    store.close()


def test_retention_never_prunes_locked_asp(tmp_path):
    store = Store(tmp_path / "raildash.db")
    locked = store.load_asp(FIXTURE.read_bytes())
    store.lock_alignment(locked["asp_id"], "v1.0")
    unlocked = store.load_asp(changed_bundle(bundle_id="bnd-unlocked"))

    assert store.prune_asp_history(keep_count=0, max_age_days=0) == 1
    assert store.asp_exact_bytes(locked["asp_id"]) == FIXTURE.read_bytes()
    assert store.asp_exact_bytes(unlocked["asp_id"]) is None
    store.close()


def test_configured_default_retention_runs_after_load(tmp_path, monkeypatch):
    # Without a learning period, which keeps a new agent's first ASP (DR-370).
    monkeypatch.setenv("RAILDASH_LEARNING_HOURS", "0")
    monkeypatch.setenv("RAILDASH_ASP_RETENTION_COUNT", "1")
    monkeypatch.setenv("RAILDASH_ASP_RETENTION_DAYS", "30")
    store = Store(tmp_path / "raildash.db")
    store.load_asp(FIXTURE.read_bytes())
    newest = store.load_asp(changed_bundle(bundle_id="bnd-newest"))
    assert [item["asp_id"] for item in store.asp_summaries()] == [newest["asp_id"]]
    store.close()


def test_automatic_retention_rejects_zero_before_opening_database(tmp_path, monkeypatch):
    monkeypatch.setenv("RAILDASH_ASP_RETENTION_COUNT", "0")
    with pytest.raises(RuntimeError, match="positive integer"):
        Store(tmp_path / "raildash.db")


def test_retention_setting_persists_across_reopen(tmp_path):
    """DR-120: a UI/CLI retention change is a DB row, not just an env var --
    it must survive a restart without re-exporting anything."""
    path = tmp_path / "raildash.db"
    store = Store(path)
    assert store.set_asp_retention(keep_count=3, max_age_days=9) == {
        "keep_count": 3,
        "max_age_days": 9,
    }
    store.close()

    reopened = Store(path)
    assert reopened.get_asp_retention() == {"keep_count": 3, "max_age_days": 9}
    reopened.close()


def test_retention_setting_rejects_non_positive_values(tmp_path):
    store = Store(tmp_path / "raildash.db")
    with pytest.raises(ValueError, match="positive integer"):
        store.set_asp_retention(keep_count=0, max_age_days=10)
    with pytest.raises(ValueError, match="positive integer"):
        store.set_asp_retention(keep_count=5, max_age_days=-1)
    store.close()


def test_asp_bundle_and_drift_explained_carry_evidence_values(tmp_path):
    """DR-120: the UI's inspect/drift-explained views need real values -- unlike
    the redacted `/api/asps/{id}/drift`, which stays field-names-only."""
    store = Store(tmp_path / "raildash.db")
    baseline = store.load_asp(FIXTURE.read_bytes())
    version = store.lock_alignment(baseline["asp_id"], "v1.0")
    store.switch_alignment(version["alignment_version_id"])
    current = store.load_asp(
        changed_bundle(bundle_id="bnd-explained", destination="private.example")
    )

    bundle = store.asp_bundle(current["asp_id"])
    assert bundle["attributes"]["declared_destinations"]["value"] == ["private.example"]
    assert store.asp_bundle("asp-does-not-exist") is None

    explained = store.drift_explained(current["asp_id"])
    assert explained["has_drift"] is True
    change = next(c for c in explained["changes"] if c["name"] == "declared_destinations")
    assert change["current"]["value"] == ["private.example"]
    assert change["baseline"]["value"] is None
    assert store.drift_explained("asp-does-not-exist") is None
    store.close()


def test_database_and_export_are_owner_only(tmp_path):
    path = tmp_path / "raildash.db"
    store = Store(path)
    asp = store.load_asp(FIXTURE.read_bytes())
    store.close()
    assert path.stat().st_mode & 0o777 == 0o600

    output = tmp_path / "bundle.json"
    assert main(["--db", str(path), "asp", "export", asp["asp_id"], str(output)]) == 0
    assert output.read_bytes() == FIXTURE.read_bytes()
    assert output.stat().st_mode & 0o777 == 0o600


def test_owner_only_drift_export_contains_full_evidence(tmp_path):
    path = tmp_path / "raildash.db"
    store = Store(path)
    baseline = store.load_asp(FIXTURE.read_bytes())
    version = store.lock_alignment(baseline["asp_id"], "v1.0")
    store.switch_alignment(version["alignment_version_id"])
    current = store.load_asp(
        changed_bundle(bundle_id="bnd-private-detail", destination="private.example")
    )
    store.close()

    output = tmp_path / "drift.json"
    assert main(
        ["--db", str(path), "asp", "drift-export", current["asp_id"], str(output)]
    ) == 0
    detail = json.loads(output.read_text())
    assert detail["current"]["attributes"]["declared_destinations"]["value"] == [
        "private.example"
    ]
    assert output.stat().st_mode & 0o777 == 0o600


def test_unsafe_database_and_export_parents_are_rejected(tmp_path):
    unsafe = tmp_path / "unsafe"
    unsafe.mkdir(mode=0o777)
    unsafe.chmod(0o777)
    with pytest.raises(RuntimeError, match="group/other writable"):
        Store(unsafe / "raildash.db")

    safe_db = tmp_path / "raildash.db"
    store = Store(safe_db)
    asp = store.load_asp(FIXTURE.read_bytes())
    store.close()
    assert main(
        ["--db", str(safe_db), "asp", "export", asp["asp_id"], str(unsafe / "out.json")]
    ) == 1


def test_cli_load_lock_switch_and_list_round_trip(tmp_path, capsys):
    db = tmp_path / "raildash.db"
    assert main(["--db", str(db), "asp", "load", str(FIXTURE)]) == 0
    loaded = json.loads(capsys.readouterr().out)
    assert loaded["asp_id"].startswith("asp-")

    assert main(["--db", str(db), "asp", "lock", loaded["asp_id"], "--version", "v1.0"]) == 0
    version = json.loads(capsys.readouterr().out)
    assert main(["--db", str(db), "asp", "switch", version["alignment_version_id"]]) == 0
    capsys.readouterr()
    assert main(["--db", str(db), "asp", "list"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["asps"][0]["asp_id"] == loaded["asp_id"]
    assert listed["alignment_versions"][0]["active"] is True


def test_standalone_acceptance_oracle_passes_without_exposing_evidence_values():
    root = Path(__file__).parents[1]
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(root)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "raildash.acceptance",
            "--fixture",
            "tests/fixtures/evidence-bundle-v1.json",
        ],
        cwd=root,
        env=environment,
        text=True,
        capture_output=True,
        check=True,
    )
    report = json.loads(result.stdout)
    assert report["acceptance"] == "passed"
    assert all(report["checks"].values())
    assert "acceptance-change.example" not in result.stdout
    assert "sha256:" not in result.stdout


def test_acceptance_oracle_refuses_an_existing_database(tmp_path):
    database = tmp_path / "existing.db"
    database.touch()
    with pytest.raises(SystemExit):
        from raildash.acceptance import main

        old_argv = sys.argv
        try:
            sys.argv = [
                "raildash-asp-acceptance",
                "--fixture",
                str(FIXTURE),
                "--database",
                str(database),
            ]
            main()
        finally:
            sys.argv = old_argv


def test_drift_explained_says_whether_a_change_is_the_agents_or_only_visibility(tmp_path):
    """DR-359: a change only in what RailMon could see (a source's reach, a
    BLIND side, or qualifiers alone) is `visibility`; a new destination is the
    agent's. The counts cover every change held, not just the page."""
    store = Store(tmp_path / "raildash.db")
    baseline = store.load_asp(FIXTURE.read_bytes())
    version = store.lock_alignment(baseline["asp_id"], "v1.0")
    store.switch_alignment(version["alignment_version_id"])
    value = copy.deepcopy(parse_bundle(FIXTURE.read_bytes()))
    value["bundle_id"] = "bnd-causes"
    value["collected_at"] = "2026-09-24T01:00:00Z"
    attributes = value["attributes"]
    # RailMon could not read the tool names before and can now.
    attributes["tool_names"] = {
        "status": "ANSWERED", "tier": "observed", "value": ["search"], "authored_by": "none",
        "method": "AgentSight snapshot",
    }
    # The same empty list, read another way: qualifiers alone.
    attributes["credential_inventory"]["method"] = "env scan, second pass"
    # The image layers are reachable now.
    value["inputs_attempted"]["image"] = {"attempted": True, "reached": True}
    # And the agent itself declares a new destination.
    attributes["declared_destinations"] = {
        "status": "ANSWERED", "tier": "declared", "value": ["new.example"], "authored_by": "none",
    }
    current = store.load_asp(json.dumps(value, sort_keys=True).encode())

    explained = store.drift_explained(current["asp_id"])
    causes = {change["name"]: change["cause"] for change in explained["changes"]}
    assert causes == {
        "tool_names": "visibility",
        "credential_inventory": "visibility",
        "image": "visibility",
        "declared_destinations": "agent",
    }
    assert explained["cause_counts"] == {"agent": 1, "visibility": 3}

    page = store.drift_explained(current["asp_id"], limit=1, offset=0)
    assert len(page["changes"]) == 1
    assert page["cause_counts"] == {"agent": 1, "visibility": 3}
    store.close()
