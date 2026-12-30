"""Data-action rows: each tool call seen, deduplicated, with what it carried
(DR-205 M1, data-actions design §4.3).

A row is an observation, not a judgement: (capture ref, class, tool,
endpoint, destination hints) with first and last seen, a count, the bytes
its arguments carried (last, max, total), their content kinds, the
arguments its schema didn't declare and whether it was streamed. The
actions are worked out when the rows are read, from the tool's current
classification (`data_actions.classify` over its trusted schemas), so a new
schema, an override or a classifier change never leaves a row stale.

Rows come from authenticated captures only, in the transaction that stores
them, inside a savepoint: a failure is reported and rolled back, and the
capture is still stored. The first open of a database from before this
classifies the last 24 hours of stored authenticated captures once.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Iterator, Mapping
from urllib.parse import urlsplit

from . import data_actions as da
from . import guardrail as g
from . import tool_calls as tc
from . import tool_schemas as ts
from .asp import parse_bundle

UNREADABLE_TOOL = "(unreadable call)"
OVERFLOW_TOOL = "(more calls)"
MAX_ROWS_PER_CAPTURE = 2000
# Rows past the bound, without destination values, before the overflow row.
MAX_ROWS_SLACK = 500
SCHEMA_WINDOW = timedelta(days=30)
# §4.4: an observed call is judged "not offered" this long after it arrives,
# against the endpoint's newest listing and every listing of the last day.
NOT_OFFERED_DELAY = timedelta(seconds=60)
NOT_OFFERED_LISTING_WINDOW = timedelta(hours=24)
# The pages of one listing (`nextCursor`) arrive close together: every page
# received within this of the newest one is part of the newest listing.
LISTING_PAGES_WINDOW = timedelta(minutes=10)
# Per agent: past this many queued calls, its calls are judged at once.
MAX_PENDING = 1000
BACKFILL_WINDOW = timedelta(hours=24)
BACKFILL_SETTING = "data_actions_backfilled_v1"
ENDPOINT_PORT_SETTING = "mcp_endpoint_ports_v1"
MAX_DESTINATION_VALUE_CHARS = 200
# Cheap substrings a stored row must hold to be worth parsing for calls; a
# POST to a known MCP endpoint is parsed whatever it holds (unreadable calls).
_CALL_MARKERS = (
    "tool_use", "tool_calls", "function_call", "custom_tool_call", "mcp_call", "tools/call",
)

DATA_ACTIONS_SCHEMA = """
-- DR-205 M1: one row per (capture, class, tool, endpoint, destination
-- hints); see raildash/data_actions_store.py. Observations only: actions are
-- worked out on read from the tool's classification.
CREATE TABLE IF NOT EXISTS data_action_calls (
    capture_ref         TEXT NOT NULL,
    class               TEXT NOT NULL,
    tool                TEXT NOT NULL,
    endpoint            TEXT NOT NULL DEFAULT '',
    destination         TEXT NOT NULL DEFAULT '',
    first_seen          TEXT NOT NULL,
    last_seen           TEXT NOT NULL,
    count               INTEGER NOT NULL,
    bytes_last          INTEGER NOT NULL,
    bytes_max           INTEGER NOT NULL,
    bytes_total         INTEGER NOT NULL,
    kinds               TEXT NOT NULL,
    undeclared          TEXT NOT NULL,
    streamed            INTEGER NOT NULL,
    schema_known        INTEGER NOT NULL,
    last_interaction_id TEXT,
    PRIMARY KEY (capture_ref, class, tool, endpoint, destination)
);
CREATE INDEX IF NOT EXISTS tool_schemas_endpoint ON tool_schemas(source, endpoint, tool);
-- DR-205 §4.4: observed calls whose endpoint's listings don't have the tool,
-- judged "not offered" once NOT_OFFERED_DELAY has passed (a listing may
-- reach RailDash in a later batch).
CREATE TABLE IF NOT EXISTS data_action_pending (
    pending_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    identity_kind   TEXT NOT NULL,
    identity_value  TEXT NOT NULL,
    interaction_id  TEXT,
    tool            TEXT NOT NULL,
    wire_tool       TEXT NOT NULL,
    endpoint        TEXT NOT NULL,
    called_at       TEXT NOT NULL,
    due_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS data_action_pending_identity
    ON data_action_pending(identity_kind, identity_value);
-- DR-205: the opt-in model's answers, by schema (raildash/classifier_model.py).
-- `answer` is NULL for a failed ask, retried after a while.
CREATE TABLE IF NOT EXISTS tool_model_answers (
    schema_key TEXT PRIMARY KEY,
    model      TEXT NOT NULL,
    answer     TEXT,
    asked_at   TEXT NOT NULL
);
"""


def destination_values(arguments_hints: Mapping[str, Any]) -> str:
    """The canonical key of a call's destination-hint values."""
    if not arguments_hints:
        return ""
    return json.dumps(arguments_hints, sort_keys=True, ensure_ascii=False)


def _union_json(old: str, new: Iterable[str]) -> str:
    merged = set(json.loads(old or "[]")) | set(new)
    return json.dumps(sorted(merged))


def capture_ref(interaction: Mapping[str, Any]) -> str:
    """The capture's own identity for its tool schemas and calls:
    `agent:<host_id>/<sandbox>/<agent_key>` for an attributed request, else
    `session:<id>`."""
    if interaction.get("attribution_state") == "attributed" and all(
        interaction.get(column) for column in ("agent_host_id", "sandbox_name", "agent_key")
    ):
        return (
            f"agent:{interaction['agent_host_id']}/{interaction['sandbox_name']}"
            f"/{interaction['agent_key']}"
        )
    return f"session:{interaction['session_id']}"


def _mcp_server_of(tool: str) -> str | None:
    """The server in a model-side `mcp__<server>__<tool>` name."""
    if tool.startswith("mcp__"):
        parts = tool.split("__", 2)
        if len(parts) == 3 and parts[1]:
            return parts[1]
    return None


class DataActionsStore:
    """Mixed into `Store`; uses its `_db`, `_lock`, `_receive_time`."""

    # The opt-in model step's cache-only lookup, set by
    # `classifier_model.start_from_env` when a model is configured.
    model_classifier: Any = None

    def _model_answer_locked(self, key: str) -> tuple[datetime, dict[str, Any] | None] | None:
        row = self._db.execute(
            "SELECT answer, asked_at FROM tool_model_answers WHERE schema_key = ?", (key,)
        ).fetchone()
        if row is None:
            return None
        asked = datetime.fromisoformat(row[1].replace("Z", "+00:00"))
        return asked, (json.loads(row[0]) if row[0] else None)

    def model_answer_fresh(self, key: str) -> bool:
        """Whether a usable answer is already stored (the worker skips it)."""
        with self._lock:
            found = self._model_answer_locked(key)
        return found is not None and found[1] is not None and not found[1].get("_invalid")

    def record_model_answer(self, key: str, model: str, answer: Mapping[str, Any] | None) -> None:
        """Store the model's answer for one schema (None: the ask failed)."""
        with self._write_transaction():
            self._db.execute(
                """INSERT INTO tool_model_answers (schema_key, model, answer, asked_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT (schema_key) DO UPDATE SET
                       answer = excluded.answer, asked_at = excluded.asked_at""",
                (key, model, json.dumps(answer) if answer is not None else None, self._receive_time()),
            )

    def _classify(self, tool: str, schemas: list[Mapping[str, Any]]) -> dict[str, Any]:
        """`data_actions.classify` with the model step when one is configured
        (answers from the cache only; see `classifier_model`)."""
        lookup = self.model_classifier
        if lookup is None:
            return da.classify(tool, schemas)
        return da.classify(tool, schemas, model_classifier=lambda schema: lookup({**schema, "tool": tool}))

    # ------------------------------------------------------------- writing

    def _record_tool_calls(
        self, interaction: dict[str, Any], capture_ref: str, *, at: str | None = None,
        observed_only: bool = False,
    ) -> list[dict[str, Any]] | None:
        """The calls one newly stored authenticated request carries, and
        returns them as recorded (for the `data_actions` rule), or None when
        reading them failed. `at` is the time to record (the capture's own,
        when backfilling). `observed_only` leaves out the calls a model asked
        for, whose rows have no endpoint."""
        raw = interaction.get("raw")
        known = self._known_mcp_endpoints()
        if isinstance(raw, str) and not any(m in raw for m in _CALL_MARKERS):
            request = {"headers": {"host": interaction.get("host")}, "path": interaction.get("path")}
            if (interaction.get("method") or "").upper() != "POST" or tc.endpoint_key(request) not in known:
                return []
        recorded: list[dict[str, Any]] = []
        self._db.execute("SAVEPOINT tool_calls_hook")
        try:
            found = self._extract_calls(interaction, capture_ref)
            now = at or self._receive_time()
            interaction_id = interaction.get("interaction_id")
            for call in found["calls"]:
                if observed_only and call["class"] != tc.OBSERVED:
                    continue
                self._upsert_call(capture_ref, call, now, interaction_id)
                recorded.append(call)
            unreadable = found["mcp_post_unreadable"]
            if unreadable and unreadable["endpoint"] in known:
                call = {
                    "class": tc.OBSERVED, "tool": UNREADABLE_TOOL, "endpoint": unreadable["endpoint"],
                    "arguments_bytes": unreadable["request_size"] or 0, "content_kinds": [],
                    "undeclared": [], "streamed": False, "schema_known": False, "destination": {},
                }
                self._upsert_call(capture_ref, call, now, interaction_id)
                recorded.append(call)
            if found["truncated"] and not observed_only:
                # Calls past the cap weren't read; that must not read as
                # nothing (fails closed, like an unreadable call).
                call = {
                    "class": tc.OBSERVED, "tool": OVERFLOW_TOOL, "endpoint": "",
                    "arguments_bytes": 0, "content_kinds": [], "undeclared": [],
                    "streamed": False, "schema_known": False, "destination": {},
                }
                self._upsert_call(capture_ref, call, now, interaction_id)
                recorded.append(call)
        except Exception as exc:  # noqa: BLE001 - evidence must still be stored
            self._db.execute("ROLLBACK TO tool_calls_hook")
            self._db.execute("RELEASE tool_calls_hook")
            print(f"raildash: tool call extraction failed: {exc!r}", file=sys.stderr)
            return None
        self._db.execute("RELEASE tool_calls_hook")
        return recorded

    def _extract_calls(self, interaction: Mapping[str, Any], capture_ref: str) -> dict[str, Any]:
        """`tool_calls.extract_tool_calls` with this store's schemas: an
        endpoint's newest listing, the newest trusted model-side schema as
        the fallback, and the trusted hosts."""
        trusted = self._trusted_model_hosts()
        return tc.extract_tool_calls(
            interaction,
            endpoint_schema=self._endpoint_schema,
            fallback_schema=lambda tool: self._fallback_schema(capture_ref, tool),
            trusted_host=lambda host: g.host_allowed(host, trusted),
        )

    def _upsert_call(
        self, capture_ref: str, call: Mapping[str, Any], now: str, interaction_id: Any,
    ) -> None:
        destination = destination_values(call.get("destination") or {})
        endpoint = call["endpoint"] or ""
        key = [capture_ref, call["class"], call["tool"], endpoint, destination]
        where = ("WHERE capture_ref = ? AND class = ? AND tool = ? AND endpoint = ? "
                 "AND destination = ?")
        existing = self._db.execute(f"SELECT * FROM data_action_calls {where}", key).fetchone()
        if existing is None:
            rows = self._db.execute(
                "SELECT count(*) FROM data_action_calls WHERE capture_ref = ?", (capture_ref,)
            ).fetchone()[0]
            if rows >= MAX_ROWS_PER_CAPTURE and destination:
                # Past the bound, a new destination value joins its tool's
                # row without one, so the tool and its actions stay visible.
                key[4] = ""
                existing = self._db.execute(f"SELECT * FROM data_action_calls {where}", key).fetchone()
            if existing is None and rows >= MAX_ROWS_PER_CAPTURE + MAX_ROWS_SLACK and call["tool"] not in (
                UNREADABLE_TOOL, OVERFLOW_TOOL
            ):
                self._upsert_call(capture_ref, {
                    **call, "tool": OVERFLOW_TOOL, "endpoint": "", "destination": {},
                }, now, interaction_id)
                return
        size = int(call["arguments_bytes"] or 0)
        undeclared = call.get("undeclared") or []
        if existing is None:
            self._db.execute(
                """INSERT INTO data_action_calls (
                       capture_ref, class, tool, endpoint, destination, first_seen, last_seen,
                       count, bytes_last, bytes_max, bytes_total, kinds, undeclared,
                       streamed, schema_known, last_interaction_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (*key, now, now, size, size, size, json.dumps(sorted(call["content_kinds"])),
                 json.dumps(sorted(undeclared)), int(bool(call["streamed"])),
                 int(bool(call["schema_known"])), interaction_id),
            )
            return
        self._db.execute(
            f"""UPDATE data_action_calls SET
                   last_seen = max(last_seen, ?), count = count + 1, bytes_last = ?,
                   bytes_max = max(bytes_max, ?), bytes_total = bytes_total + ?,
                   kinds = ?, undeclared = ?, streamed = max(streamed, ?),
                   schema_known = max(schema_known, ?), last_interaction_id = ?
               {where}""",
            (now, size, size, size, _union_json(existing["kinds"], call["content_kinds"]),
             _union_json(existing["undeclared"], undeclared), int(bool(call["streamed"])),
             int(bool(call["schema_known"])), interaction_id, *key),
        )

    def _offered_locked(self, endpoint: str, tool: str, called_at: datetime) -> bool | None:
        """Whether an endpoint offers a tool (§4.4): it is in the endpoint's
        newest listing, whatever its age (every page of it: pages received
        within `LISTING_PAGES_WINDOW` of the newest), or in any listing of
        the 24 hours before the call. None when no listing was ever captured
        from the endpoint: there is nothing to compare."""
        newest = self._db.execute(
            "SELECT max(last_seen) FROM tool_schemas WHERE source = ? AND endpoint = ?",
            (ts.SOURCE_MCP_TOOLS_LIST, endpoint),
        ).fetchone()[0]
        if newest is None:
            return None
        pages_from = self._receive_time(datetime.fromisoformat(newest.replace("Z", "+00:00")) - LISTING_PAGES_WINDOW)
        window_from = self._receive_time(called_at - NOT_OFFERED_LISTING_WINDOW)
        return self._db.execute(
            "SELECT 1 FROM tool_schemas WHERE source = ? AND endpoint = ? AND tool = ? "
            "AND last_seen >= ? LIMIT 1",
            (ts.SOURCE_MCP_TOOLS_LIST, endpoint, tool, min(pages_from, window_from)),
        ).fetchone() is not None

    def _known_mcp_endpoints(self) -> set[str]:
        """Endpoints that answered `tools/list`, plus every declared MCP
        server `url` in an agent's newest ASP (§4.3)."""
        listed = {
            row[0] for row in self._db.execute(
                "SELECT DISTINCT endpoint FROM tool_schemas WHERE source = ?",
                (ts.SOURCE_MCP_TOOLS_LIST,),
            )
        }
        return listed | self._asp_facts()["mcp_endpoints"]

    def _endpoint_schema(self, endpoint: str, tool: str) -> dict[str, Any] | None:
        """The endpoint's newest `tools/list` entry for a tool (§4.3)."""
        row = self._db.execute(
            "SELECT input_schema FROM tool_schemas WHERE source = ? AND endpoint = ? AND tool = ? "
            "ORDER BY last_seen DESC, rowid DESC LIMIT 1",
            (ts.SOURCE_MCP_TOOLS_LIST, endpoint, tool),
        ).fetchone()
        return json.loads(row[0]) if row is not None else None

    def _fallback_schema(self, capture_ref: str, tool: str) -> dict[str, Any] | None:
        """The newest model-side schema of a tool for this capture, when the
        request a call came from couldn't be read (§4.3)."""
        trusted = self._trusted_model_hosts()
        for row in self._db.execute(
            "SELECT input_schema, host FROM tool_schemas WHERE capture_ref = ? AND tool = ? "
            "AND source IN (?, ?) ORDER BY last_seen DESC",
            (capture_ref, tool, ts.SOURCE_MODEL_REQUEST, ts.SOURCE_PROVIDER_MCP_LIST),
        ):
            # Only a list the agent sent to a trusted host (§4.1): a doctored
            # one sent elsewhere must not become the schema a call is held to.
            if g.host_allowed(row[1] or None, trusted):
                return json.loads(row[0])
        return None

    def _backfill_data_actions(self) -> None:
        """Once per database: the last 24 hours of stored authenticated
        captures get their schemas and calls recorded, at their own capture
        times, so the Data actions group and the guardrail's first offer
        have data from the start."""
        if self._db.execute("SELECT 1 FROM settings WHERE key = ?", (BACKFILL_SETTING,)).fetchone():
            return
        cutoff = (datetime.now(timezone.utc) - BACKFILL_WINDOW).strftime("%Y-%m-%dT%H:%M:%S")
        last_id = 0
        while True:
            rows = self._db.execute(
                "SELECT * FROM interactions WHERE authenticated = 1 AND id > ? "
                "AND timestamp >= ? ORDER BY id LIMIT 200",
                (last_id, cutoff),
            ).fetchall()
            if not rows:
                break
            now = datetime.now(timezone.utc)
            for row in rows:
                stored = dict(row)
                last_id = stored["id"]
                self._record_capture_tools(stored, at=self._capture_time(stored["timestamp"], now))
        self._db.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
            (BACKFILL_SETTING, self._receive_time()),
        )

    def _rekey_mcp_endpoints(self) -> None:
        """Once per database (DR-394): rows keyed by an MCP endpoint without
        its port get the port their own capture's host had. Servers on one
        host shared their rows, so theirs are recorded again from the
        captures."""
        if self._db.execute("SELECT 1 FROM settings WHERE key = ?", (ENDPOINT_PORT_SETTING,)).fetchone():
            return
        for table, capture in (("tool_schemas", "interaction_id"), ("data_action_calls", "last_interaction_id"),
                               ("data_action_pending", "interaction_id")):
            rows = self._db.execute(
                f"SELECT t.rowid, t.endpoint, i.host FROM {table} t "
                f"JOIN interactions i ON i.interaction_id = t.{capture} "
                "WHERE t.endpoint != '' AND i.host LIKE '%:%'"
            ).fetchall()
            for rowid, endpoint, host in rows:
                name, authority = g.normalize_host(host), g.endpoint_authority(host)
                if name and authority != name and endpoint.startswith(f"{name}/"):
                    new = authority + endpoint[len(name):]
                    self._db.execute(f"UPDATE OR IGNORE {table} SET endpoint = ? WHERE rowid = ?", (new, rowid))
                    if table == "data_action_pending":
                        self._db.execute("UPDATE data_action_pending SET tool = replace(tool, ?, ?) WHERE rowid = ?",
                                         (f"mcp@{endpoint}__", f"mcp@{new}__", rowid))
        self._record_shared_hosts()
        self._db.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                         (ENDPOINT_PORT_SETTING, self._receive_time()))

    def _record_shared_hosts(self) -> None:
        """For hosts reached on more than one port: every server's tool lists
        and call rows, recorded again from the captures of the agents that
        had them, in the order they arrived, so a call is read against the
        list its server had given by then. A shared row holds every server's
        calls together (undeclared arguments, bytes, count), so none of them
        can keep it. Captures are never deleted."""
        authorities: dict[str, set[str]] = {}
        for (host,) in self._db.execute("SELECT DISTINCT host FROM interactions WHERE host IS NOT NULL"):
            if name := g.normalize_host(host):
                authorities.setdefault(name, set()).add(g.endpoint_authority(host) or name)
        shared = {name for name, found in authorities.items() if len(found) > 1}
        if not shared:
            return
        # What was recorded, by agent and host. The rows say it, not a
        # capture's own time, which can be missing or days before it arrived.
        lists = self._recorded_spans("tool_schemas", "source", ts.SOURCE_MCP_TOOLS_LIST, shared)
        calls = self._recorded_spans("data_action_calls", "class", tc.OBSERVED, shared)
        captures = []
        for row in self._db.execute(
            "SELECT id, session_id, host, timestamp, attribution_state, agent_host_id, sandbox_name, agent_key "
            "FROM interactions WHERE authenticated = 1 AND upper(method) = 'POST' AND host IS NOT NULL ORDER BY id"
        ):
            key = (capture_ref(dict(row)), g.normalize_host(row["host"]))
            times = []
            for spans in (lists, calls):
                if key not in spans:
                    times.append(None)
                    continue
                first, last = spans[key]
                at = self._time_within(row["timestamp"], (first, last))
                # Captures are stored as they arrive: none is older than the one before it.
                spans[key] = (at, last)
                times.append(at)
            if any(times):
                captures.append((row["id"], *times))
        for table, column, value in (("tool_schemas", "source", ts.SOURCE_MCP_TOOLS_LIST),
                                     ("data_action_calls", "class", tc.OBSERVED)):
            for rowid, endpoint in self._db.execute(
                f"SELECT rowid, endpoint FROM {table} WHERE {column} = ? AND endpoint != ''", (value,)
            ).fetchall():
                if g.normalize_host(endpoint.split("/", 1)[0]) in shared:
                    self._db.execute(f"DELETE FROM {table} WHERE rowid = ?", (rowid,))
        for each, listed_at, called_at in captures:
            row = dict(self._db.execute("SELECT * FROM interactions WHERE id = ?", (each,)).fetchone())
            if listed_at and "tools/list" in (row["raw"] or ""):
                self._record_tool_schemas(row, at=listed_at)
            if called_at:
                self._record_tool_calls(row, capture_ref(row), at=called_at, observed_only=True)

    def _recorded_spans(
        self, table: str, column: str, value: str, hosts: set[str],
    ) -> dict[tuple[str, str], tuple[str, str]]:
        """The first and last time `table` has for each agent and host."""
        spans: dict[tuple[str, str], tuple[str, str]] = {}
        for ref, endpoint, first, last in self._db.execute(
            f"SELECT capture_ref, endpoint, first_seen, last_seen FROM {table} WHERE {column} = ? AND endpoint != ''",
            (value,),
        ):
            if (host := g.normalize_host(endpoint.split("/", 1)[0])) in hosts:
                low, high = spans.get((ref, host), (first, last))
                spans[(ref, host)] = min(low, first), max(high, last)
        return spans

    def _time_within(self, value: Any, span: tuple[str, str]) -> str:
        """A capture's own time, kept inside the span its row had; the last
        time when it has none."""
        end = datetime.fromisoformat(span[1].replace("Z", "+00:00"))
        return max(span[0], self._capture_time(value, end))

    def _capture_time(self, value: Any, now: datetime) -> str:
        """A capture's own timestamp in `_receive_time`'s fixed-width form, so
        it sorts with the rest, and never later than now (a future or
        unparsable value would otherwise pin `last_seen` for good)."""
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            parsed = now
        return self._receive_time(min(parsed, now))

    # ------------------------------------------------------------- reading

    def _asp_facts(self) -> dict[str, Any]:
        """What the newest ASP of every agent says that data actions use:
        inference-endpoint hosts (trusted for tool lists, §4.1) and declared
        MCP server endpoints (known for unreadable calls, §4.3). Cached until
        the ASP table changes."""
        stamp = tuple(self._db.execute("SELECT max(rowid), count(*) FROM asps").fetchone())
        cached = getattr(self, "_asp_facts_cache", None)
        if cached is not None and cached[0] == stamp:
            return cached[1]
        hosts: set[str] = set()
        endpoints: set[str] = set()
        servers: dict[str, str] = {}
        for row in self._db.execute(
            """SELECT exact_bundle FROM asps a WHERE stored_at = (
                   SELECT max(stored_at) FROM asps b
                   WHERE b.identity_kind = a.identity_kind AND b.identity_value = a.identity_value)"""
        ):
            try:
                bundle = parse_bundle(bytes(row[0]))
                if g.is_multi_agent(bundle):
                    continue
                attributes = g._attributes(bundle)
                endpoint = attributes.get("inference_endpoint") or {}
                if endpoint.get("status") == "ANSWERED":
                    host = g._url_host(endpoint.get("value"))
                    if host:
                        hosts.add(host)
                declared = attributes.get("mcp_servers_declared") or {}
                if declared.get("status") == "ANSWERED" and isinstance(declared.get("value"), list):
                    for server in declared["value"]:
                        url = server.get("url") if isinstance(server, dict) else None
                        if isinstance(url, str) and url:
                            parts = urlsplit(url)
                            endpoint = tc.endpoint_key(
                                {"headers": {"host": parts.netloc}, "path": parts.path or "/"}
                            )
                            endpoints.add(endpoint)
                            name = server.get("name")
                            normalized = g.normalize_mcp_server(name) if isinstance(name, str) else ""
                            # The name is the agent's own writing: one with
                            # `__` would split differently from a tool name
                            # and lend its words to the tool's (§5), so it
                            # isn't lined up and the endpoint keeps `mcp@`.
                            # Global, like the trusted hosts (single-user):
                            # the first agent's name for an endpoint wins.
                            if normalized and "__" not in normalized:
                                servers.setdefault(endpoint, normalized)
            except Exception:  # noqa: BLE001 - an unreadable ASP adds nothing
                continue
        facts = {"inference_hosts": hosts, "mcp_endpoints": endpoints, "servers": servers}
        self._asp_facts_cache = (stamp, facts)
        return facts

    def _trusted_model_hosts(self) -> tuple[str, ...]:
        """Known providers plus every agent's `inference_endpoint` host
        (design §4.1): a tool list sent anywhere else is stored but never
        classified. Single-user: any agent's endpoint is trusted for all."""
        return tuple(sorted(set(ts.KNOWN_MODEL_HOSTS) | self._asp_facts()["inference_hosts"]))

    def _trusted_schemas(
        self, capture_refs: list[str], trusted: tuple[str, ...], tools: Iterable[str] | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        cutoff = (datetime.now(timezone.utc) - SCHEMA_WINDOW).strftime("%Y-%m-%dT%H:%M:%S")
        marks = ",".join("?" * len(capture_refs))
        query = f"SELECT * FROM tool_schemas WHERE capture_ref IN ({marks}) AND last_seen >= ?"
        params: list[Any] = [*capture_refs, cutoff]
        if tools is not None:
            names = sorted(set(tools))
            if not names:
                return {}
            query += f" AND tool IN ({','.join('?' * len(names))})"
            params.extend(names)
        out: dict[str, list[dict[str, Any]]] = {}
        for row in self._db.execute(query, params):
            item = dict(row)
            if item["source"] != ts.SOURCE_MCP_TOOLS_LIST and not g.host_allowed(item["host"] or None, trusted):
                continue
            item["input_schema"] = json.loads(item["input_schema"])
            item["annotations"] = json.loads(item["annotations"]) if item["annotations"] else None
            out.setdefault(item["tool"], []).append(item)
        return out

    def _name_and_schemas(self, rows: list[dict[str, Any]], schemas: Mapping[str, list[dict[str, Any]]]) -> None:
        """Give each row (`class`, `tool`, `endpoint`) its shown `_name` and
        the `_schemas` that classify it. The line-up (§4.1): an observed
        call at a declared server's endpoint is that server's
        `mcp__<server>__<tool>`, and its model-side schemas count with the
        server's listing; one at an undeclared endpoint is
        `mcp@<endpoint>__<tool>`. Endpoint listings count within the 30-day
        window; `schemas` are the captures' trusted ones by tool."""
        servers = self._asp_facts()["servers"]  # endpoint -> declared server name
        by_server = {name: endpoint for endpoint, name in servers.items()}
        endpoints = {row["endpoint"] for row in rows if row["class"] == tc.OBSERVED and row["endpoint"]}
        for row in rows:
            server = _mcp_server_of(row["tool"]) if row["class"] == tc.REQUESTED else None
            if server in by_server:
                endpoints.add(by_server[server])
        listed: dict[tuple[str, str], list[dict[str, Any]]] = {}
        cutoff = (datetime.now(timezone.utc) - SCHEMA_WINDOW).strftime("%Y-%m-%dT%H:%M:%S")
        if endpoints:
            ordered = sorted(endpoints)
            # One query for every endpoint listing the rows need.
            for item in self._db.execute(
                f"SELECT * FROM tool_schemas WHERE source = ? AND last_seen >= ? AND endpoint IN "
                f"({','.join('?' * len(ordered))})",
                (ts.SOURCE_MCP_TOOLS_LIST, cutoff, *ordered),
            ):
                listed.setdefault((item["endpoint"], item["tool"]), []).append({
                    **dict(item), "input_schema": json.loads(item["input_schema"]),
                    "annotations": json.loads(item["annotations"]) if item["annotations"] else None,
                })
        for row in rows:
            if row["class"] == tc.OBSERVED and row["endpoint"] and row["tool"] not in (
                UNREADABLE_TOOL, OVERFLOW_TOOL
            ):
                server = servers.get(row["endpoint"])
                row["_name"] = (
                    f"mcp__{server}__{row['tool']}" if server else f"mcp@{row['endpoint']}__{row['tool']}"
                )
                row["_schemas"] = listed.get((row["endpoint"], row["tool"]), []) + (
                    schemas.get(row["_name"], []) if server else []
                )
            else:
                row["_name"] = row["tool"]
                row["_schemas"] = list(schemas.get(row["tool"], []))
                server = _mcp_server_of(row["tool"]) if row["class"] == tc.REQUESTED else None
                if server in by_server:
                    bare = row["tool"].split("__", 2)[2]
                    row["_schemas"] += listed.get((by_server[server], bare), [])

    def _calls_for_rule(self, capture_ref: str, calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """One request's recorded calls as the `data_actions` rule reads them
        (`guardrail.evaluate_data_actions`): the shown tool name, the
        classified actions and the rest. The caller holds the transaction."""
        if not calls:
            return []
        servers = self._asp_facts()["servers"]
        needed = {call["tool"] for call in calls}
        needed |= {f"mcp__{servers[call['endpoint']]}__{call['tool']}" for call in calls
                   if call["class"] == tc.OBSERVED and call.get("endpoint") in servers}
        # Only the schemas these calls need, not the capture's every one.
        schemas = self._trusted_schemas([capture_ref], self._trusted_model_hosts(), needed)
        rows = [{"class": call["class"], "tool": call["tool"], "endpoint": call["endpoint"] or ""}
                for call in calls]
        self._name_and_schemas(rows, schemas)
        out = []
        for row, call in zip(rows, calls):
            special = call["tool"] in (UNREADABLE_TOOL, OVERFLOW_TOOL)
            classification = None if special else self._classify(row["_name"], row["_schemas"])
            out.append({
                "tool": row["_name"] if not special else f"mcp@{call['endpoint'] or '(more calls)'}",
                "class": call["class"],
                "classified": list(classification["actions"]) if classification else [],
                # For the proposal, which must not allow a weak read alone.
                "weak_read": bool(classification and classification["weak_read"]),
                "reasons": list(classification["reasons"]) if classification else [],
                "undeclared": list(call.get("undeclared") or []),
                "unreadable": special,
                "bytes": int(call.get("arguments_bytes") or 0),
                "content_kinds": list(call.get("content_kinds") or []),
                "endpoint": call["endpoint"] or None,
                "wire_tool": call["tool"],
                "arguments": call.get("arguments") or {},
                "not_offered": False,
            })
        return out

    def data_action_rows(self, capture_refs: Iterable[str]) -> list[dict[str, Any]]:
        """The data-action rows of some captures, each with its actions as
        classified now (§4.3), upload rows first, then by last seen."""
        with self._lock:
            return self._data_action_rows_locked(capture_refs)

    def _window_calls_locked(self, requests: Iterable[Mapping[str, Any]]) -> Iterator[list[dict[str, Any]]]:
        """Each request's MCP tool calls, read again as the rule would judge them now."""
        for request in requests:
            raw = request.get("raw")
            if isinstance(raw, str) and not any(marker in raw for marker in _CALL_MARKERS):
                continue  # no call can be in it; an unreadable POST isn't a call to allow
            ref = capture_ref(request)
            yield self._calls_for_rule(ref, self._extract_calls(request, ref)["calls"])

    def _read_only_arguments_locked(self, requests: Iterable[Mapping[str, Any]]) -> list[dict[str, str]]:
        """The tool arguments whose SQL only read in `requests` (DR-322)."""
        seen: dict[tuple[str, str], set[str]] = {}
        for calls in self._window_calls_locked(requests):
            g.add_argument_kinds(seen, calls)
        return g.read_only_argument_entries(seen)

    def _data_actions_proposal_locked(
        self, requests: Iterable[Mapping[str, Any]], start: datetime, end: datetime,
    ) -> dict[str, Any]:
        """§4.4's `data_actions` proposal from an agent's own captured
        requests in a learning window.

        Allowed: every MCP tool called in the window, with the actions its
        calls had (an unclassified one as `unclassified`), and every
        declared MCP tool whose only action is a read from the name table
        or arguments. Every other declared MCP tool, weak reads included,
        is listed as blocked until allowed, with its actions and reasons,
        and so is a called tool whose only action is a weak read: a call
        doesn't make its server's hint or description true (RC-414).
        `read_only_statements` is each argument whose SQL only read (DR-322).
        Returns `{"rule": {...}, "blocked_until_allowed": [...]}`."""
        requests = list(requests)
        refs = sorted({capture_ref(request) for request in requests})
        rule: dict[str, Any] = {"allowed": [], "overrides": {}, "unclassified": "flag"}
        if not refs:
            return {"rule": rule, "blocked_until_allowed": []}
        # What the agent did in the window: its own requests there (chosen by
        # capture time), each call read again and classified as the rule
        # would judge it now. Not the lifetime rows: those also hold calls
        # made after the window, an undeclared upload among them.
        called: dict[str, set[str]] = {}
        weak: dict[str, list[str]] = {}  # called tools with a weak read: their reasons
        statements: dict[tuple[str, str], set[str]] = {}
        for calls in self._window_calls_locked(requests):
            g.add_argument_kinds(statements, calls)
            for call in calls:
                if call["unreadable"] or not g.judged_tool(call["tool"]):
                    continue
                actions = set(call["classified"])
                if call["undeclared"]:
                    actions.add(da.UPLOAD)
                called.setdefault(call["tool"], set()).update(actions or {"unclassified"})
                if call["weak_read"]:
                    weak.setdefault(call["tool"], call["reasons"])
        # Every declared tool: model-side lists and endpoint listings.
        trusted = self._trusted_model_hosts()
        schemas = self._trusted_schemas(refs, trusted)
        marks = ",".join("?" * len(refs))
        pseudo = [{"class": tc.REQUESTED, "tool": tool, "endpoint": ""} for tool in schemas]
        pseudo += [
            {"class": tc.OBSERVED, "tool": row[0], "endpoint": row[1]}
            for row in self._db.execute(
                f"SELECT DISTINCT tool, endpoint FROM tool_schemas WHERE source = ? "
                f"AND capture_ref IN ({marks})",
                (ts.SOURCE_MCP_TOOLS_LIST, *refs),
            )
        ]
        self._name_and_schemas(pseudo, schemas)
        declared: dict[str, list[dict[str, Any]]] = {}
        for row in pseudo:
            if g.judged_tool(row["_name"]):
                declared.setdefault(row["_name"], []).extend(row["_schemas"])
        blocked = []
        for tool in sorted(declared):
            if tool in called:
                continue
            result = self._classify(tool, declared[tool])
            if result["actions"] == [da.READ] and not result["weak_read"]:
                called[tool] = {da.READ}
                continue
            blocked.append({
                "tool": tool, "actions": result["actions"], "weak_read": result["weak_read"],
                "unclassified": result["unclassified"], "reasons": result["reasons"],
            })
        for tool, reasons in weak.items():
            if called[tool] == {da.READ}:
                del called[tool]
                blocked.append({"tool": tool, "actions": [da.READ], "weak_read": True,
                                "unclassified": False, "reasons": reasons})
        blocked.sort(key=lambda item: item["tool"])
        order = (*g.DATA_ACTION_KINDS, *g.DATA_ACTION_PSEUDO)
        rule["allowed"] = [
            {"tool": tool, "actions": [action for action in order if action in actions]}
            for tool, actions in sorted(called.items())
        ]
        rule.update(g.read_only_arguments(statements))  # DR-322
        return {"rule": rule, "blocked_until_allowed": blocked}

    def data_action_tool(self, name: str) -> dict[str, Any] | None:
        """One tool, for the panel's "Why": its classification now (reasons
        and notes), and the schemas behind it, over every capture that
        called it. None when no call of it was recorded."""
        # Only the captures that called something by this name: the shown
        # name, or the name on the wire (`mcp@<endpoint>__<t>` and an
        # observed `mcp__<server>__<t>` were called as `<t>`).
        wire = {name}
        if name.startswith("mcp__") and len(name.split("__", 2)) == 3:
            wire.add(name.split("__", 2)[2])
        if name.startswith("mcp@") and "__" in name:
            wire.add(name.split("__", 1)[1])
        with self._lock:
            refs = [row[0] for row in self._db.execute(
                f"SELECT capture_ref FROM data_action_calls WHERE tool IN "
                f"({','.join('?' * len(wire))}) GROUP BY capture_ref "
                f"ORDER BY max(last_seen) DESC LIMIT 500",
                sorted(wire),
            )]
            rows = [row for row in self._data_action_rows_locked(refs, keep_schemas=True)
                    if row["tool"] == name]
            if not rows:
                return None
            # Classified under the lock: the model step reads its cache.
            return self._tool_view_locked(name, rows)

    def _tool_view_locked(self, name: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
        schemas: dict[str, dict[str, Any]] = {}
        for row in rows:
            for item in row.get("schemas") or []:
                key = f"{item.get('source')}|{item.get('endpoint') or ''}|{item.get('schema_hash')}"
                schemas.setdefault(key, {
                    "source": item.get("source"), "endpoint": item.get("endpoint") or None,
                    "host": item.get("host") or None, "description": item.get("description"),
                    "input_schema": item.get("input_schema"), "annotations": item.get("annotations"),
                    "last_seen": item.get("last_seen"),
                })
        classification = self._classify(name, [
            {"description": s["description"], "input_schema": s["input_schema"], "annotations": s["annotations"]}
            for s in schemas.values()
        ])
        return {
            "tool": name,
            "classification": classification,
            "schemas": sorted(schemas.values(), key=lambda s: s.get("last_seen") or "", reverse=True),
            "calls": sum(row["count"] for row in rows),
            "classes": sorted({row["class"] for row in rows}),
        }

    def _data_action_rows_locked(
        self, capture_refs: Iterable[str], *, keep_schemas: bool = False,
    ) -> list[dict[str, Any]]:
        refs = sorted(set(capture_refs))
        if not refs:
            return []
        trusted = self._trusted_model_hosts()
        schemas = self._trusted_schemas(refs, trusted)
        marks = ",".join("?" * len(refs))
        rows = [dict(row) for row in self._db.execute(
            f"SELECT * FROM data_action_calls WHERE capture_ref IN ({marks})", refs
        )]
        self._name_and_schemas(rows, schemas)
        out = []
        for row in rows:
            special = row["tool"] in (UNREADABLE_TOOL, OVERFLOW_TOOL)
            name = row.pop("_name", row["tool"])
            used = row.pop("_schemas", [])
            classification = None if special else self._classify(name, used)
            undeclared = json.loads(row["undeclared"])
            actions = list(classification["actions"]) if classification else []
            if undeclared and da.UPLOAD not in actions:
                actions = [a for a in da.ACTIONS if a in {*actions, da.UPLOAD}]
            out.append({
                "capture_ref": row["capture_ref"],
                "class": row["class"],
                "tool": name,
                "wire_tool": row["tool"],
                "endpoint": row["endpoint"] or None,
                "destination": json.loads(row["destination"]) if row["destination"] else {},
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
                "count": row["count"],
                "bytes": {"last": row["bytes_last"], "max": row["bytes_max"], "total": row["bytes_total"]},
                "content_kinds": json.loads(row["kinds"]),
                "undeclared": undeclared,
                "streamed": bool(row["streamed"]),
                "schema_known": bool(row["schema_known"]),
                "actions": actions,
                "unclassified": bool(classification and classification["unclassified"] and not undeclared),
                # Calls past a bound weren't read either: both fail closed.
                "unreadable": row["tool"] in (UNREADABLE_TOOL, OVERFLOW_TOOL),
                "classification": classification,
                **({"schemas": used} if keep_schemas else {}),
            })
        uploads = [item for item in out if da.UPLOAD in item["actions"] or item["unreadable"]]
        others = [item for item in out if not (da.UPLOAD in item["actions"] or item["unreadable"])]
        uploads.sort(key=lambda item: item["last_seen"], reverse=True)
        others.sort(key=lambda item: item["last_seen"], reverse=True)
        return uploads + others
