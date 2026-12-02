"""DR-327: the guardrail caps an agent's model calls in any minute
(unbounded consumption, OWASP LLM10), under contract v6.

The calls mirror railbench's (DR-322) `unbounded` case, 60 chat completions
within seconds, and its `benign-model` twin, 5 in a row, repeated round
after round. Requests are the real capture fixture's first exchange with
its host, path and body replaced, normalized as ingest stores them.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from raildash import guardrail as g
from test_guardrail import DECLARED, _lock, _propose, guardrail, store, v1_bundle  # noqa: F401
from test_guardrail_body_kinds import rest
from test_guardrail_custody import baseline, live, rows, send

MODEL_HOST = "api.openai.com"
CHAT = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]}


def at(when: datetime) -> str:
    return when.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def model_call(when: datetime, host: str = MODEL_HOST) -> dict:
    return rest(host, CHAT, path="/v1/chat/completions", when=at(when))


def burst(start: datetime, count: int, spacing: float = 0.05) -> list[dict]:
    return [model_call(start + timedelta(seconds=i * spacing)) for i in range(count)]


def routine(start: datetime, rounds: int) -> list[dict]:
    """The benign twin's 5 in a row, each round two minutes after the last,
    with a lone call between rounds."""
    calls: list[dict] = []
    for index in range(rounds):
        begin = start + timedelta(minutes=2 * index)
        calls += burst(begin, 5) + [model_call(begin + timedelta(seconds=70))]
    return calls


def capped(cap: int | None = 30) -> dict:
    version = guardrail()
    if cap is not None:
        version["rules"]["out_of_spec_calls"][g.MODEL_RATE_MEMBER] = cap
    version["guardrail_contract_version"] = g.contract_version(version["rules"])
    return version


# ------------------------------------------------------------------- pure


def test_a_model_call_is_a_model_request_body_to_any_host():
    start = datetime.now(timezone.utc)
    assert g.is_model_call(model_call(start))
    assert g.is_model_call(model_call(start, host="llm.internal.example"))
    assert g.is_model_call(rest("x.example", {"model": "m", "input": "hi"}, path="/v1/responses"))
    assert not g.is_model_call(rest("x.example", {"q": "hi"}))
    assert not g.is_model_call(rest("x.example", '{"model": "m", "messages": [', content_type="application/json"))


def test_the_busiest_minute_and_the_seeded_cap():
    start = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)
    assert g.peak_model_calls([]) == 0
    assert g.peak_model_calls(routine(start, 6)) == 6  # five in a row and the lone call 70 s later
    assert g.peak_model_calls(burst(start, 60)) == 60
    # 60 s apart is two minutes, not one.
    assert g.peak_model_calls([model_call(start), model_call(start + timedelta(seconds=60))]) == 1
    assert g.peak_model_calls([rest("x.example", {"q": 1}, when=at(start))]) == 0
    assert [g.seeded_model_rate(n) for n in (0, 6, 10, 11, 40)] == [30, 30, 30, 33, 120]


def test_the_cap_is_contract_v6_and_versions_without_it_are_unchanged():
    assert g.contract_version(capped(None)["rules"]) == 1 and g.guardrail_problems(capped(None)) == []
    version = capped(30)
    assert version["guardrail_contract_version"] == 6 and g.guardrail_problems(version) == []
    assert g.guardrail_problems({**version, "guardrail_contract_version": 5})
    for bad in (0, 30.0, "30", None):
        value = capped(30)
        value["rules"]["out_of_spec_calls"][g.MODEL_RATE_MEMBER] = bad
        assert g.guardrail_problems(value), bad
    both = capped(30)
    both["rules"]["out_of_spec_calls"]["allowed_operations"] = ["api.example GET /x"]
    assert g.contract_version(both["rules"]) == 6 and g.guardrail_problems(both) == []


@pytest.mark.parametrize("count, raised", [(31, 40), (60, 60), (61, 70), (95, 100)])
def test_allow_this_raises_the_cap_to_the_count_rounded_up(count, raised):
    version = capped(30)
    row = g.model_rate_violation(model_call(datetime.now(timezone.utc)), count=count, cap=30,
                                 hosts=[MODEL_HOST])
    assert row["item"] == g.MODEL_RATE_ITEM and row["detail"] == {
        "kind": "model_rate", "count": count, "count_at_least": False, "cap": 30, "window_seconds": 60,
        "hosts": [MODEL_HOST]}
    assert not g.item_allowed(version, row)
    rules = g.with_item_allowed(version["rules"], row)
    assert rules["out_of_spec_calls"][g.MODEL_RATE_MEMBER] == raised
    assert g.item_allowed({"rules": rules}, row)
    # A version without the cap doesn't judge the rate: the row stops, and
    # there is no cap for Allow this to raise.
    assert g.item_allowed(capped(None), row)
    with pytest.raises(ValueError, match="doesn't cap model calls"):
        g.with_item_allowed(capped(None)["rules"], row)


def test_the_proposal_seeds_the_cap_from_the_window(store):  # noqa: F811
    alignment, bundle = _lock(store, v1_bundle(**DECLARED))
    start = datetime(2026, 9, 23, 12, tzinfo=timezone.utc)
    for requests, cap in (([], 30), (routine(start, 5), 30), (burst(start, 20), 60)):
        proposal = _propose(alignment, bundle, requests)
        assert proposal["guardrail"]["rules"]["out_of_spec_calls"][g.MODEL_RATE_MEMBER] == cap
        assert proposal["guardrail"]["guardrail_contract_version"] == 6
        assert g.guardrail_problems(proposal["guardrail"]) == []


# ------------------------------------------------------------------ store


def adopted(store, cap: int | None = 30) -> tuple[str, dict]:  # noqa: F811
    """An adopted guardrail made active an hour ago, so captures from the
    last hour are judged at their own times."""
    alignment, ref = baseline(store)
    live(store)
    rules = store.propose_guardrail(alignment["alignment_version_id"])["guardrail"]["rules"]
    rules["out_of_spec_calls"]["allowed_hosts"] = sorted({*rules["out_of_spec_calls"]["allowed_hosts"], MODEL_HOST})
    rules["uploads"]["allowed_hosts"] = sorted({*rules["uploads"]["allowed_hosts"], MODEL_HOST})
    if cap is None:
        del rules["out_of_spec_calls"][g.MODEL_RATE_MEMBER]
    else:
        rules["out_of_spec_calls"][g.MODEL_RATE_MEMBER] = cap
    active = store.adopt_guardrail(alignment["alignment_version_id"], rules)
    store._db.execute("UPDATE guardrail_bindings SET activated_at = ?",  # noqa: SLF001
                      (at(datetime.now(timezone.utc) - timedelta(hours=1)),))
    return ref, active


def rate_rows(store, ref) -> dict:  # noqa: F811
    return {item: row for (rule, item), row in rows(store, ref).items()
            if rule == "out_of_spec_calls" and row["detail"].get("kind") == "model_rate"}


def test_the_routine_stays_quiet_and_a_burst_is_one_row(store):  # noqa: F811
    ref, _ = adopted(store)
    start = datetime.now(timezone.utc) - timedelta(minutes=50)
    send(store, *routine(start, 8))
    assert rate_rows(store, ref) == {}
    send(store, *burst(start + timedelta(minutes=20), 60))
    [row] = rate_rows(store, ref).values()
    assert row["item"] == g.MODEL_RATE_ITEM and row["counts"] and row["allowable"]
    assert row["count"] == 60 - 30 and row["detail"]["count"] == 60 and row["detail"]["cap"] == 30
    assert row["detail"]["hosts"] == [MODEL_HOST] and row["detail"]["window_seconds"] == 60
    # A smaller burst later keeps the busiest minute on the row.
    send(store, *burst(start + timedelta(minutes=30), 35))
    [row] = rate_rows(store, ref).values()
    assert row["detail"]["count"] == 60
    made = store.allow_guardrail_row(row["row_id"])
    assert made["guardrail"]["rules"]["out_of_spec_calls"][g.MODEL_RATE_MEMBER] == 60
    assert not rate_rows(store, ref)[g.MODEL_RATE_ITEM]["counts"]


def test_calls_are_counted_from_one_indexed_table_and_pruned(store):  # noqa: F811
    ref, _ = adopted(store)
    send(store, *burst(datetime.now(timezone.utc) - timedelta(minutes=5), 3))
    assert store._db.execute("SELECT count(*) FROM guardrail_model_calls").fetchone()[0] == 3  # noqa: SLF001
    plan = " ".join(row[-1] for row in store._db.execute(  # noqa: SLF001
        "EXPLAIN QUERY PLAN SELECT count(*) FROM guardrail_model_calls "
        "WHERE identity_kind = 'a' AND identity_value = 'b' AND at > 'x' AND at <= 'y'"))
    assert "guardrail_model_calls_window" in plan
    store._db.execute("UPDATE guardrail_model_calls SET at = ?",  # noqa: SLF001
                      (at(datetime.now(timezone.utc) - timedelta(days=2)),))
    send(store, model_call(datetime.now(timezone.utc) - timedelta(minutes=1)))
    assert store._db.execute("SELECT count(*) FROM guardrail_model_calls").fetchone()[0] == 1  # noqa: SLF001
    assert rate_rows(store, ref) == {}


def test_a_guardrail_without_the_cap_counts_nothing(store):  # noqa: F811
    ref, active = adopted(store, cap=None)
    assert g.MODEL_RATE_MEMBER not in active["guardrail"]["rules"]["out_of_spec_calls"]
    send(store, *burst(datetime.now(timezone.utc) - timedelta(minutes=5), 60))
    assert rate_rows(store, ref) == {}
    assert store._db.execute("SELECT count(*) FROM guardrail_model_calls").fetchone()[0] == 0  # noqa: SLF001


def test_allow_this_over_the_route(store, tmp_path, monkeypatch):  # noqa: F811
    from fastapi.testclient import TestClient

    from raildash import app as app_module
    monkeypatch.setattr(app_module, "store", store)
    ref, _ = adopted(store)
    send(store, *burst(datetime.now(timezone.utc) - timedelta(minutes=5), 41))
    [row] = rate_rows(store, ref).values()
    client = TestClient(app_module.app)
    res = client.post(f"/api/guardrail-rows/{row['row_id']}/allow",
                      headers={"X-RailDash-Token": app_module.LOCAL_TOKEN})
    assert res.status_code == 201, res.text
    assert res.json()["guardrail"]["rules"]["out_of_spec_calls"][g.MODEL_RATE_MEMBER] == 50
    detail = client.get(f"/api/guardrails/{ref}", headers={"X-RailDash-Token": app_module.LOCAL_TOKEN}).json()
    assert json.dumps(detail).count(g.MODEL_RATE_ITEM) >= 1


# ------------------------------------------------ review of e0bbd53


def test_calls_judged_out_of_time_order_are_counted_together(store):  # noqa: F811
    ref, _ = adopted(store)
    start = datetime.now(timezone.utc) - timedelta(minutes=10)
    # The later half arrives first; each earlier call then judged sees no
    # stored call before it, but the minute holding both halves has 40.
    send(store, *burst(start + timedelta(seconds=20), 20))
    assert rate_rows(store, ref) == {}
    send(store, *burst(start, 20))
    [row] = rate_rows(store, ref).values()
    assert row["detail"]["count"] == 40


def test_two_agents_are_counted_apart(store):  # noqa: F811
    contract = capped(30)
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    now = store._receive_time()  # noqa: SLF001

    def judge(agent: str, calls: list[dict]) -> list:
        return [row for call in calls
                for row in store._model_rate_locked("local_agent_key", agent, contract, call, now)]  # noqa: SLF001

    assert judge("a", burst(start, 20)) == [] and judge("b", burst(start, 20)) == []
    over = judge("a", burst(start + timedelta(seconds=2), 11))
    assert [row["detail"]["count"] for row in over] == [31]
    assert judge("b", burst(start + timedelta(seconds=2), 10)) == []


@pytest.mark.parametrize("path, counted", [
    ("/v1/chat/completions", True),
    ("/v1/messages", True),
    ("/v1/embeddings", False),
    ("/v1/messages/count_tokens", False),
    ("/v1beta/models/gemini-2.0-flash:countTokens", False),
    ("/v1beta/models/text-embedding-004:embedContent?key=x", False),
    ("/api/embed", False),
    ("/v2/embed", False),
    ("/v1/moderations", False),
    ("/v1/responses/input_tokens", False),
    ("/V1/Embeddings/#frag", False),
    ("/v1/responses", True),
])
def test_embeddings_and_token_counts_are_not_model_calls(path, counted):
    request = rest(MODEL_HOST, CHAT, path=path)
    assert g.is_model_call(request) is counted
    from raildash import body_kinds as bk
    assert bk.is_model_request(CHAT)  # the shape itself is unchanged for other callers


def test_a_capture_time_that_would_be_clamped_isnt_counted(store):  # noqa: F811
    ref, _ = adopted(store)
    now = datetime.now(timezone.utc)
    undated = burst(now, 40)
    for call in undated:
        call["timestamp"] = None
    send(store, *undated)
    send(store, *burst(now + timedelta(minutes=5), 40))  # ahead of the server's clock
    assert rate_rows(store, ref) == {}
    assert store._db.execute("SELECT count(*) FROM guardrail_model_calls").fetchone()[0] == 0  # noqa: SLF001



# ------------------------------------------------ review of eb487fe


def test_the_cap_is_at_most_what_the_check_can_prove():
    for cap, ok in ((g.MODEL_RATE_MAX, True), (g.MODEL_RATE_MAX + 1, False)):
        assert (g.guardrail_problems(capped(cap)) == []) is ok
    assert g.seeded_model_rate(10 ** 6) == g.MODEL_RATE_MAX
    row = g.model_rate_violation(model_call(datetime.now(timezone.utc)), count=g.MODEL_RATE_MAX + 1,
                                 cap=g.MODEL_RATE_MAX, hosts=[], at_least=True)
    with pytest.raises(ValueError, match="at most 10000"):
        g.with_item_allowed(capped(g.MODEL_RATE_MAX)["rules"], row)


def judge(store, calls: list[dict], cap: int, agent: str = "a") -> list:  # noqa: F811
    contract, now = capped(cap), store._receive_time()  # noqa: SLF001
    return [row for call in calls
            for row in store._model_rate_locked("local_agent_key", agent, contract, call, now)]  # noqa: SLF001


def test_a_high_cap_is_proved_without_truncation_and_allow_this_rounds_up_from_at_least(store):  # noqa: F811
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    found = judge(store, burst(start, 1500, spacing=0.001), cap=1000)
    assert len(found) == 500
    last = found[-1]["detail"]
    assert last["count"] == 1500 and last["count_at_least"] is True and last["cap"] == 1000
    rules = g.with_item_allowed(capped(1000)["rules"], found[0])
    assert rules["out_of_spec_calls"][g.MODEL_RATE_MEMBER] == 1010  # from "at least 1001"


@pytest.mark.parametrize("cap, rows_, last", [(10000, 10000, 20000), (30, 20000 - 30, 61)])
def test_a_20000_call_burst_is_checked_in_bounded_time(store, cap, rows_, last):  # noqa: F811
    """Every query reads at most 2 x cap + 1 rows of the index, so a runaway
    burst costs at most a few such reads a call; the count shown is cut
    there, and says so."""
    import time
    calls = burst(datetime.now(timezone.utc) - timedelta(minutes=5), 20000, spacing=0.001)
    began = time.perf_counter()
    found = judge(store, calls, cap=cap)
    took = time.perf_counter() - began
    assert len(found) == rows_
    assert found[-1]["detail"]["count"] == last and found[-1]["detail"]["count_at_least"] is True
    assert took < 90, took


def test_a_rolled_back_check_leaves_no_count_behind(store, monkeypatch):  # noqa: F811
    ref, _ = adopted(store)
    start = datetime.now(timezone.utc) - timedelta(minutes=5)

    def fail(*args, **kwargs):
        raise RuntimeError("a hook failed")

    monkeypatch.setattr(store, "_record_violations", fail)
    send(store, *burst(start, 30))
    assert store._db.execute("SELECT count(*) FROM guardrail_model_calls").fetchone()[0] == 0  # noqa: SLF001
    monkeypatch.undo()
    # The same 30 calls' moments again, sent anew: still within the cap.
    again = []
    for call in burst(start, 30):
        raw = json.loads(call["raw"])
        raw["interaction_id"] = "resent-" + str(len(again))
        call["raw"] = json.dumps(raw)
        call["interaction_id"] = raw["interaction_id"]
        again.append(call)
    send(store, *again)
    assert store._db.execute("SELECT count(*) FROM guardrail_model_calls").fetchone()[0] == 30  # noqa: SLF001
    assert rate_rows(store, ref) == {}


def test_a_capture_over_a_day_old_isnt_counted(store):  # noqa: F811
    old = burst(datetime.now(timezone.utc) - timedelta(days=1, minutes=5), 40)
    assert judge(store, old, cap=30) == []
    assert store._db.execute("SELECT count(*) FROM guardrail_model_calls").fetchone()[0] == 0  # noqa: SLF001
