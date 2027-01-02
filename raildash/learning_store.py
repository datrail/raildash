"""The learning period (DR-370, railxia/docs design/2026-12-10-learning-period).

A new agent learns for `RAILDASH_LEARNING_HOURS` (default 24; 0 turns
learning off and leaves the flow as it was). An agent identity with no
active baseline starts learning when an ASP of it is stored and it has no
learning row yet: the start and that first ASP are written once to the
`learning` table, and retention keeps that ASP while the agent learns. An
agent with an active baseline never starts. Learning ends when the agent
gets an active baseline by any route; a lock alone doesn't end it.

The review screen (`learning_review`) shows the proposed baseline (an ASP
of the agent, the newest by default), what changed between the period's
first ASP and it (the comparison drift uses), and the guardrail
`propose_guardrail` makes over this agent's own requests from the period's
start to now (at least `PROPOSAL_LOOKBACK`), read by agent before the cap.
`proposal_digest` is taken over all of it for that ASP, so a newer ASP
alone doesn't change it, and `adopt_learning` refuses (409) when the
screen it recomputes in its write transaction has a different digest. It
then makes the ASP the baseline and adopts the proposal, with the checked
would-be violations allowed, as the first guardrail version
(`created_by: "learn"`): both or neither.

Mixed into `raildash.store.Store`, whose `_db`, `_lock`,
`_write_transaction` and identity helpers it uses, beside `GuardrailCustody`.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Sequence

from .asp import compare_alignment, contract_change, parse_bundle

LEARNING_HOURS = 24
LEARNING_HOURS_ENV = "RAILDASH_LEARNING_HOURS"
# Requests read per page while looking for one agent's own.
LEARNING_READ_PAGE = 1_000

LEARNING_SCHEMA = """
-- DR-370: one row per agent identity that started a learning period, written
-- once with its first ASP. Additive: a database with no rows here behaves as
-- before, and an older RailDash ignores the table.
CREATE TABLE IF NOT EXISTS learning (
    identity_kind  TEXT NOT NULL,
    identity_value TEXT NOT NULL,
    started_at     TEXT NOT NULL,
    first_asp_id   TEXT NOT NULL,
    ended_at       TEXT,
    ended_reason   TEXT,
    PRIMARY KEY(identity_kind, identity_value)
);
"""

APPROVES = (
    "Adopting makes this ASP the baseline and this guardrail the agent's first, "
    "so it approves what the agent did while it learned."
)


class LearningChangedError(ValueError):
    """The screen changed since it was shown (409)."""


def learning_hours() -> int:
    """`RAILDASH_LEARNING_HOURS`, read once at startup so a bad value stops it."""
    raw = os.environ.get(LEARNING_HOURS_ENV, str(LEARNING_HOURS))
    try:
        value = int(raw)
        datetime.now(timezone.utc) + timedelta(hours=value)
    except (ValueError, OverflowError) as exc:
        raise RuntimeError(f"{LEARNING_HOURS_ENV} must be a non-negative whole number of hours") from exc
    if value < 0:
        raise RuntimeError(f"{LEARNING_HOURS_ENV} must be a non-negative whole number of hours")
    return value


def _digest(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _instant(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class LearningStore:
    """Store methods for the learning period."""

    _db: sqlite3.Connection
    _learning_hours: int = 0

    # ------------------------------------------------------------ writes

    def _learning_on_asp_locked(self, asp_id: str, kind: str, value: str, stored_at: str) -> None:
        """Start learning for an identity with no active baseline and no
        learning row. The caller holds the write transaction."""
        if self._learning_hours <= 0:
            return
        if self._db.execute(
            "SELECT 1 FROM active_bindings WHERE identity_kind = ? AND identity_value = ?",
            (kind, value),
        ).fetchone() is not None:
            return
        self._db.execute(
            """INSERT OR IGNORE INTO learning (identity_kind, identity_value, started_at, first_asp_id)
               VALUES (?, ?, ?, ?)""",
            (kind, value, stored_at, asp_id),
        )

    def _end_learning_locked(self, kind: str, value: str, reason: str) -> None:
        self._db.execute(
            """UPDATE learning SET ended_at = ?, ended_reason = ?
               WHERE identity_kind = ? AND identity_value = ? AND ended_at IS NULL""",
            (self._receive_time(), reason, kind, value),
        )

    # ------------------------------------------------------------- reads

    def _learning_row_locked(self, kind: str, value: str) -> sqlite3.Row | None:
        """The identity's open learning row, or None (also with learning off)."""
        if self._learning_hours <= 0:
            return None
        return self._db.execute(
            "SELECT * FROM learning WHERE identity_kind = ? AND identity_value = ? AND ended_at IS NULL",
            (kind, value),
        ).fetchone()

    def _learning_identities_locked(self) -> list[tuple[str, str]]:
        if self._learning_hours <= 0:
            return []
        return [
            (row[0], row[1])
            for row in self._db.execute(
                "SELECT identity_kind, identity_value FROM learning WHERE ended_at IS NULL"
            )
        ]

    def _learning_view_locked(
        self, kind: str, value: str, now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """The card's state: `learning` with hours left, or `ready` to review
        once the period is over; None when the agent isn't learning."""
        row = self._learning_row_locked(kind, value)
        if row is None:
            return None
        now = now or datetime.now(timezone.utc)
        ends = _instant(row["started_at"]) + timedelta(hours=self._learning_hours)
        left = (ends - now).total_seconds()
        received = self._db.execute(
            "SELECT count(*) FROM asps WHERE identity_kind = ? AND identity_value = ? "
            "AND julianday(stored_at) >= julianday(?)",
            (kind, value, row["started_at"]),
        ).fetchone()[0]
        return {
            "state": "learning" if left > 0 else "ready",
            "started_at": row["started_at"],
            "ends_at": self._receive_time(ends),
            "hours_left": math.ceil(left / 3600) if left > 0 else 0,
            "first_asp_id": row["first_asp_id"],
            "asps_received": received,
        }

    def _agent_requests_locked(
        self, kind: str, value: str, start: datetime, end: datetime,
    ) -> tuple[list[dict[str, Any]], bool]:
        """This agent's own authenticated requests from `start` to `end`,
        newest first, read by agent before the cap: every agent's requests
        in the window are read page by page and given out as
        `_owned_requests_locked` gives them, until the agent has
        `PROPOSAL_MAX_REQUESTS`. Returns them and whether there were more."""
        candidates = self._owner_candidates_locked(kind, value)
        low, high = int(start.timestamp() * 1e9), int(end.timestamp() * 1e9)
        mine: list[dict[str, Any]] = []
        cursor: tuple[int, int] | None = None
        while True:
            if cursor is None:
                rows = self._db.execute(
                    """SELECT * FROM interactions
                       WHERE authenticated = 1 AND timestamp_ns BETWEEN ? AND ?
                       ORDER BY timestamp_ns DESC, id DESC LIMIT ?""",
                    (low, high, LEARNING_READ_PAGE),
                ).fetchall()
            else:
                rows = self._db.execute(
                    """SELECT * FROM interactions
                       WHERE authenticated = 1 AND timestamp_ns BETWEEN ? AND ?
                         AND (timestamp_ns, id) < (?, ?)
                       ORDER BY timestamp_ns DESC, id DESC LIMIT ?""",
                    (low, high, *cursor, LEARNING_READ_PAGE),
                ).fetchall()
            for row in rows:
                request = dict(row)
                if self._owned_by(request, candidates, kind, value):
                    if len(mine) == gs.PROPOSAL_MAX_REQUESTS:
                        return mine, True
                    mine.append(request)
            if len(rows) < LEARNING_READ_PAGE:
                return mine, False
            cursor = (rows[-1]["timestamp_ns"], rows[-1]["id"])

    def _changed_while_learning_locked(
        self, first_asp_id: str, asp: sqlite3.Row,
    ) -> dict[str, Any]:
        """The period's first ASP compared with `asp` the way drift compares
        a baseline with a newer ASP. A different rule pack, bundle version
        or sanitization policy is said as such (`CONTRACT_MISMATCH`), not listed as changes."""
        first = self._db.execute("SELECT * FROM asps WHERE asp_id = ?", (first_asp_id,)).fetchone()
        if first is None:
            return {"first_asp_id": first_asp_id, "comparable": False, "reason": "FIRST_ASP_MISSING"}
        contracts = {
            "first": {"bundle_version": first["bundle_version"], "rule_pack_version": first["rule_pack_version"]},
            "proposed": {"bundle_version": asp["bundle_version"], "rule_pack_version": asp["rule_pack_version"]},
        }
        alignment = {
            "alignment_contract_version": 1,
            "alignment_version_id": "aspver-learning-first",
            "version": "learning-first",
            "locked_at": first["stored_at"],
            "agent_identity": self._identity_object(first["identity_kind"], first["identity_value"]),
            "contract": contracts["first"],
            "asp": {"asp_id": first["asp_id"], "digest": first["digest"]},
        }
        local_key = (
            json.loads(asp["identity_value"]) if asp["identity_kind"] == "local_agent_key" else None
        )
        try:
            result = compare_alignment(
                alignment, bytes(first["exact_bundle"]), bytes(asp["exact_bundle"]),
                current_agent_key=local_key,
            )
        except ValueError:
            result = {"comparable": False, "reason": "IDENTITY_MISMATCH"}
        if result["reason"] == "CONTRACT_MISMATCH":
            result["contract_change"] = contract_change(
                bytes(first["exact_bundle"]), bytes(asp["exact_bundle"]))
        return {"first_asp_id": first["asp_id"], "contracts": contracts, **result}

    def _learning_screen_locked(
        self, kind: str, value: str, row: sqlite3.Row, asp: sqlite3.Row, now: datetime,
    ) -> dict[str, Any]:
        identity = self._identity_object(kind, value)
        alignment = {
            "alignment_contract_version": 1,
            "alignment_version_id": "aspver-proposed",
            "version": "proposed",
            "locked_at": self._receive_time(now),
            "agent_identity": identity,
            "contract": {"bundle_version": asp["bundle_version"], "rule_pack_version": asp["rule_pack_version"]},
            "asp": {"asp_id": asp["asp_id"], "digest": asp["digest"]},
        }
        start = min(_instant(row["started_at"]), now - g.PROPOSAL_LOOKBACK)
        mine, capped = self._agent_requests_locked(kind, value, start, now)
        proposal = self._proposal_over_locked(
            kind, value, alignment, parse_bundle(bytes(asp["exact_bundle"])), mine, start, now,
            cache_key=("learning", asp["asp_id"]),
        )
        if proposal["guardrail"] is not None:
            for violation in proposal["would_be_violations"]:
                violation["id"] = _digest(
                    [violation["rule"], violation["item"], violation.get("detail")]
                )[len("sha256:"):][:16]
                try:
                    gs._allowed_by_one_click(proposal["guardrail"], violation)
                except ValueError:
                    violation["allowable"] = False
                else:
                    violation["allowable"] = True
        covers_from = (
            self._receive_time(datetime.fromtimestamp(mine[-1]["timestamp_ns"] / 1e9, timezone.utc))
            if capped and mine else None
        )
        window = {
            "start": self._receive_time(start),
            "end": self._receive_time(now),
            "requests_read": len(mine),
            "capped": capped,
            # With more requests than the proposal reads, the part of the
            # period it covers: the newest ones, from here to the end.
            "covers_from": covers_from,
        }
        changed = self._changed_while_learning_locked(row["first_asp_id"], asp)
        stable_proposal = json.loads(json.dumps(proposal))
        if stable_proposal.get("guardrail") is not None:
            stable_proposal["guardrail"].pop("created_at", None)
        screen = {
            "agent_ref": gs.agent_ref(kind, value),
            "agent_identity": identity,
            "learning": self._learning_view_locked(kind, value, now),
            "proposed_baseline": self._asp_summary(asp, replayed=False, include_digest=False),
            "changed_while_learning": changed,
            "proposal": proposal,
            "window": window,
            "lock_only": proposal["guardrail"] is None,
            "approves": APPROVES,
        }
        # Over what the screen shows for this ASP: not the clock (the
        # period's hours left, the window's moving ends, the proposed
        # version's created_at), so a newer ASP or time alone doesn't
        # change it and a request captured in between does.
        screen["proposal_digest"] = _digest({
            "asp": {"asp_id": asp["asp_id"], "digest": asp["digest"]},
            "changed_while_learning": changed,
            "proposal": stable_proposal,
            "window": {"requests_read": len(mine), "capped": capped, "covers_from": covers_from},
        })
        return screen

    def _learning_asp_locked(self, kind: str, value: str, asp_id: str | None) -> sqlite3.Row:
        if asp_id is None:
            asp = self._db.execute(
                """SELECT * FROM asps WHERE identity_kind = ? AND identity_value = ?
                   ORDER BY stored_at DESC, rowid DESC LIMIT 1""",
                (kind, value),
            ).fetchone()
        else:
            asp = self._db.execute(
                "SELECT * FROM asps WHERE asp_id = ? AND identity_kind = ? AND identity_value = ?",
                (asp_id, kind, value),
            ).fetchone()
        if asp is None:
            raise KeyError("no such ASP for this agent")
        return asp

    def _learning_target_locked(self, ref: str) -> tuple[str, str, sqlite3.Row]:
        kind, value = self._resolve_agent_ref(ref)
        row = self._learning_row_locked(kind, value)
        if row is None:
            raise KeyError("this agent is not learning")
        return kind, value, row

    def learning_review(self, ref: str, *, now: datetime | None = None) -> dict[str, Any]:
        """The review screen for a learning agent, over its newest ASP."""
        with self._lock:
            kind, value, row = self._learning_target_locked(ref)
            asp = self._learning_asp_locked(kind, value, None)
            return self._learning_screen_locked(kind, value, row, asp, now or datetime.now(timezone.utc))

    def adopt_learning(
        self, ref: str, asp_id: str, version: str | None, proposal_digest: str, allow: Sequence[str],
    ) -> dict[str, Any]:
        """**Adopt**: in one write transaction, recompute the screen for
        `asp_id`, refuse if its digest isn't `proposal_digest`, make the ASP
        the active baseline, and adopt the proposal, with the would-be
        violations listed in `allow` (their ids) allowed, as the agent's first
        guardrail version. Both are stored or neither."""
        if version is not None:
            self._check_version_label(version)
        with self._write_transaction():
            kind, value, row = self._learning_target_locked(ref)
            asp = self._learning_asp_locked(kind, value, asp_id)
            screen = self._learning_screen_locked(kind, value, row, asp, datetime.now(timezone.utc))
            if screen["proposal_digest"] != proposal_digest:
                raise LearningChangedError(
                    "what the agent did changed since this screen was shown; review it again"
                )
            proposal = screen["proposal"]
            rules = None
            if proposal["guardrail"] is not None:
                if self._active_guardrail_row(kind, value) is not None:
                    raise ValueError("this agent already has an active guardrail; edit it instead")
                by_id = {v["id"]: v for v in proposal["would_be_violations"]}
                unknown = [item for item in allow if item not in by_id]
                if unknown:
                    raise ValueError("allow names an item the screen doesn't list: " + ", ".join(unknown[:5]))
                rules = proposal["guardrail"]["rules"]
                for item in dict.fromkeys(allow):
                    rules = gs._allowed_by_one_click({**proposal["guardrail"], "rules": rules}, by_id[item])
            elif allow:
                raise ValueError("a multi-agent baseline gets no guardrail proposal, so nothing can be allowed")
            self._end_learning_locked(kind, value, "adopted")
            baseline = self._make_baseline_locked(asp, version)
            guardrail = None
            if rules is not None:
                created = self._create_version_locked(
                    kind, value, rules,
                    derived_from=baseline["alignment_version"]["alignment_version_id"],
                    created_by="learn",
                    detail={"asp_id": asp["asp_id"], "allowed": len(dict.fromkeys(allow))},
                )
                guardrail = self._version_view(created, active=True)
            return {"agent_ref": ref, "baseline": baseline, "guardrail": guardrail}


# Last, as module references: `guardrail_store` and `guardrail` read the
# store module while it loads (see the end of `guardrail_store`).
from . import guardrail as g  # noqa: E402
from . import guardrail_store as gs  # noqa: E402
