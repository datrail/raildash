"""DR-351: the capture plan Rail Center serves the proxy, read as the proxy
reads it, so RailDash keys a call by the same context keys.

A port of what datrail/railguard's `rail-model` crate (Apache-2.0) does
with a plan, at main 5ec1b4e, limited to what RailDash uses:

- `parse_plan`: `capture/plan.rs`'s `accept_plan`, the plan's shape and the
  proxy's ceilings, then its schema major and redaction version. A plan
  the proxy wouldn't apply is refused whole (`CapturePlanError`). Rail
  Center's `GET /v1/capture-plan` serves the plan bare, as the port reads
  it; taking the plan out of an older Rail Center's `/v1/dg-bundle` answer
  first (`_plan_of_bundle`) is RailDash's own.
- `take`: `capture/compile.rs` and `capture/call.rs`, the first entry whose
  `match` holds for a call, in plan order, among those implying the call's
  host or none. A refused entry (an op this reader doesn't know, a path a
  match doesn't read), a condition that can't be told (`Ambiguous`, a body
  that isn't JSON) or a path that matches no entry ends the walk: the
  catch-all takes the call. Conditions as `condition/{grammar,evaluate}.rs`
  read them; the request line as `request_line.rs`, `authority.rs` and
  `redaction.rs` read it; the body as `body/{tree,mcp}.rs`.
- `context_values`: `call.rs`'s `read_key`, the text each context key of
  the record finds, where the proxy would write a value.

Not ported: measures, windows and the step budget (RailDash judges one
kept call, never a stream), and a body read leniently past the JSON
grammar (RailDash reads such a body as not JSON, so its body conditions
send the call to the catch-all, as an ambiguous value does at the proxy).
A struct written as a list, which serde would also read by position, is
refused; Rail Center writes none.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import parse_qsl, urlsplit

SCHEMA_MAJOR = 1
REDACTION_VERSION = 1
MAX_PLAN_BYTES = 4 * 1024 * 1024
OVERFLOW_ID = "overflow"
CATCH_ALL = "catch_all"
REDACTED = "[redacted]"
UNPARSEABLE = "[unparseable]"
OTHER_METHOD = "[other]"
STANDARD_METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH")
OPS = ("existing", "not_existing", "eq", "ne", "lt", "lte", "gt", "gte", "in", "contains", "not_contains",
       "matches")
_U32 = 2**32 - 1
_U64 = 2**64 - 1
MAX_KEPT_CHARS = 256
MAX_HOST_CHARS = 253
MAX_NESTING = 256
_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
# `redaction.rs`'s SECRET_SHAPES, `asp_redaction`'s SECRET_TOKEN_RES: the
# whole value in a shape some vendor issues credentials in.
_SECRET_SHAPES = re.compile(
    r"sk-[A-Za-z0-9_-]{8,}|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{12,}"
    r"|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{6,}|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|xapp-[0-9]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{30,}|shpat_[a-f0-9]{20,}|hf_[A-Za-z0-9]{30,}"
    r"|dop_v1_[a-f0-9]{32,}|AIza[0-9A-Za-z_-]{30,}|ya29\.[A-Za-z0-9_-]{20,}|A(?:KIA|SIA)[0-9A-Z]{16}",
    re.ASCII,
)
# The marker RailMon's sanitizer and RailDash leave for a removed value.
_SANITIZED = re.compile(r"\[redacted(?::[a-z0-9_]+)?\]|\[REDACTED\]")
_HOST_LABEL = re.compile(r"[a-z0-9_-]+", re.ASCII)
_UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_HEX = frozenset("0123456789abcdefABCDEF")


class CapturePlanError(ValueError):
    """Why a capture plan can't be used; it is refused whole."""


# ------------------------------------------------------------------ values


class _Ambiguous:
    """A value readers differ on: a key repeated (letter case ignored), or
    one that doesn't decode."""


AMBIGUOUS = _Ambiguous()


@dataclass(frozen=True)
class Marker:
    """A request line's value not told as sent, compared as its spelling."""
    spelling: str


@dataclass(frozen=True)
class _Number:
    """A body's number, kept as written: a context key keeps that text."""
    raw: str

    @property
    def value(self) -> float:
        try:
            return float(self.raw)
        except (ValueError, OverflowError):
            return float("inf")


class _Object(list):
    """A JSON object's members, `(key, value)` in order, a repeated key kept."""


class _BodyUnread:
    """A body that isn't read as JSON."""


BODY_UNREAD = _BodyUnread()
_ABSENT = object()


class _Unwritable:
    """A plan number past a double, which serde_json can't hold."""


# ------------------------------------------------------------------ paths


@dataclass(frozen=True)
class Path:
    """A path under `request`: `kind` one of whole, endpoint_key, headers,
    header, host, method, path, redacted_path, query, mcp_method, mcp_tool,
    body; `arg` its segment index, header or query name, or body steps;
    `index` a query value's index."""
    kind: str
    arg: Any = None
    index: int | None = None

    @property
    def reads_the_body(self) -> bool:
        return self.kind in ("body", "mcp_method", "mcp_tool")


def _index(step: Any) -> int | None:
    if type(step) is int and 0 <= step <= _U64:
        return step
    return None


def _request_path(steps: list[Any]) -> Path | None:
    """`grammar.rs`'s `RequestPath::parse`: the steps past `request`."""
    if steps and steps[0] == "body":
        body = []
        for step in steps[1:]:
            if isinstance(step, str):
                body.append(step)
            elif _index(step) is not None:
                body.append(step)
            else:
                return None
        return Path("body", tuple(body))
    if len(steps) == 2 and steps[0] in ("path", "redacted_path"):
        index = _index(steps[1])
        return None if index is None else Path(steps[0], index)
    if len(steps) >= 2 and steps[0] == "query" and isinstance(steps[1], str) and steps[1]:
        if len(steps) == 2:
            return Path("query", steps[1])
        if len(steps) == 3 and _index(steps[2]) is not None:
            return Path("query", steps[1], steps[2])
        return None
    if not all(isinstance(step, str) for step in steps):
        return None
    named = {(): "whole", ("endpoint_key",): "endpoint_key", ("headers",): "headers", ("host",): "host",
             ("method",): "method", ("path",): "path", ("redacted_path",): "redacted_path",
             ("mcp", "method"): "mcp_method", ("mcp", "tool"): "mcp_tool"}
    key = tuple(steps)
    if key in named:
        return Path(named[key])
    if len(steps) == 2 and steps[0] == "headers":
        return Path("header", steps[1])
    return None


def _from_steps(steps: list[Any]) -> tuple[str, Path | None] | None:
    """A path's source and, under `request`, its path; None for a source
    or a step this reader doesn't know."""
    if not steps or not isinstance(steps[0], str):
        return None
    if steps[0] == "ticket":
        return ("ticket", None) if all(isinstance(step, str) for step in steps[1:]) else None
    if steps[0] == "request":
        path = _request_path(list(steps[1:]))
        return None if path is None else ("request", path)
    return None


def _read_path(spelled: Any) -> tuple[str, Path | None] | None:
    """Either spelling: a dotted string, every step a key, or a list."""
    if isinstance(spelled, str):
        return _from_steps(spelled.split("."))
    if isinstance(spelled, list):
        return _from_steps(spelled)
    return None


# A match reads the request line and the body, never a header or the query.
_MATCH_READS = frozenset({"body", "host", "method", "mcp_method", "mcp_tool"})
_RECORD_READS = frozenset({"host", "method", "mcp_tool", "body"})


def _match_reads(path: Path) -> bool:
    if path.kind in ("path", "redacted_path"):
        return path.arg is None
    return path.kind in _MATCH_READS


def _record_path(steps: Any) -> Path:
    """`plan.rs`'s `read_record_path`: a list, read by a record: its host,
    method, MCP tool, body, query or one path segment."""
    read = _from_steps(steps) if isinstance(steps, list) else None
    path = read[1] if read is not None and read[0] == "request" else None
    if path is None or not (
        path.kind in _RECORD_READS or path.kind == "query"
        or (path.kind in ("path", "redacted_path") and path.arg is not None)
    ):
        raise ValueError("a path a record doesn't read")
    if path.kind == "body" and any(step == "" for step in path.arg):
        raise ValueError("a path with an empty key")
    return path


# ------------------------------------------------------------- conditions


@dataclass(frozen=True)
class Condition:
    """A compiled condition: `refusal` set when it can't be evaluated."""
    path: Path | None
    op: str | None
    operand: Any = None
    refusal: str | None = None

    @property
    def reads_the_body(self) -> bool:
        return self.refusal is None and self.path is not None and self.path.reads_the_body


def _scalar(value: Any) -> Any:
    if isinstance(value, str):
        return value
    if type(value) in (int, float):
        return float(value)
    return _ABSENT


def _compile_condition(value: Any) -> Condition:
    """`grammar.rs`'s `read_condition`, then `compile_condition` for a
    capture plan."""
    if not isinstance(value, dict) or _has_unwritable(value):
        return Condition(None, None, refusal="invalid")
    op = value.get("op")
    if not isinstance(op, str):
        return Condition(None, None, refusal="invalid")
    if op not in OPS:
        return Condition(None, op, refusal="unknown_op")
    read = _read_path(value.get("path"))
    operand: Any = None
    if op in ("eq", "ne", "contains", "not_contains"):
        operand = _scalar(value.get("value", _ABSENT)) if "value" in value else _ABSENT
    elif op in ("lt", "lte", "gt", "gte"):
        found = value.get("value")
        operand = float(found) if type(found) in (int, float) else _ABSENT
    elif op == "in":
        found = value.get("value")
        operand = (tuple(item for item in (_scalar(item) for item in found) if item is not _ABSENT)
                   if isinstance(found, list) else _ABSENT)
    elif op == "matches":
        operand = value["value"] if isinstance(value.get("value"), str) else _ABSENT
    if read is None or operand is _ABSENT:
        return Condition(None, op, refusal="invalid")
    source, path = read
    if source != "request" or path is None or not _match_reads(path):
        return Condition(path, op, refusal="not_for_use")
    return Condition(path, op, operand)


def _has_unwritable(value: Any) -> bool:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, _Unwritable):
            return True
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


# ------------------------------------------------------------------- plan


@dataclass(frozen=True)
class ContextKey:
    name: str
    path: Path
    function: str  # "none" or "sha256"


@dataclass(frozen=True)
class Entry:
    id: str
    host: str | None
    refusal: str | None
    conditions: tuple[Condition, ...]
    context_keys: tuple[ContextKey, ...]


@dataclass(frozen=True)
class Plan:
    entries: tuple[Entry, ...]
    catch_all_id: str
    summary: dict[str, Any]


class _Doc(dict):
    """A JSON object of the plan, with the keys it repeats."""
    repeated: frozenset[str] = frozenset()


def _pairs_to_doc(pairs: list[tuple[str, Any]]) -> _Doc:
    doc = _Doc()
    seen: set[str] = set()
    repeated = set()
    for key, value in pairs:
        if key in seen:
            repeated.add(key)
        seen.add(key)
        doc[key] = value
    doc.repeated = frozenset(repeated)
    return doc


def _plan_float(text: str) -> Any:
    value = float(text)
    return _Unwritable() if value in (float("inf"), float("-inf")) else value


def _plan_int(text: str) -> Any:
    """An integer within a u64 or an i64 as itself; past them serde_json
    reads it as a double, or can't."""
    value = int(text)
    if -(2**63) <= value <= _U64:
        return value
    try:
        return float(value)
    except OverflowError:
        return _Unwritable()


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} isn't JSON")


def _field(doc: Any, name: str, at: str, *, required: bool = True) -> Any:
    """A struct's field as serde reads it: present and not repeated."""
    if not isinstance(doc, dict):
        raise CapturePlanError(f"{at} isn't a JSON object")
    if name in doc.repeated:
        raise CapturePlanError(f"{at}: duplicate field {name}")
    if required and name not in doc:
        raise CapturePlanError(f"{at}: no {name}")
    return doc.get(name)


def _unsigned(doc: Any, name: str, at: str, top: int) -> int:
    value = _field(doc, name, at)
    if type(value) is not int or not 0 <= value <= top:
        raise CapturePlanError(f"{at}: {name} isn't a whole number from 0 to {top}")
    return value


def _string(doc: Any, name: str, at: str) -> str:
    value = _field(doc, name, at)
    if not isinstance(value, str):
        raise CapturePlanError(f"{at}: {name} isn't a string")
    return value


def _schema_version(text: Any) -> tuple[int, int] | None:
    if not isinstance(text, str) or "." not in text:
        return None
    major, minor = text.split(".", 1)
    if not (major.isascii() and major.isdigit() and minor.isascii() and minor.isdigit()):
        return None
    if int(major) > _U32 or int(minor) > _U32:
        return None
    return int(major), int(minor)


def _context_key(value: Any, at: str) -> ContextKey:
    if not isinstance(value, dict):
        raise CapturePlanError(f"{at}: a context key isn't a JSON object")
    name = _field(value, "name", at, required=False)
    if not isinstance(name, str):
        raise CapturePlanError(f"{at}: a context key with no name that's a string")
    if not _NAME.fullmatch(name):
        raise CapturePlanError(f"{at}: context key {name}: its name isn't lowercase letters, digits and _, "
                               "from a letter, up to 32")
    where = f"{at}: context key {name}"
    if _field(value, "path", where, required=False) is None:
        raise CapturePlanError(f"{where}: no path")
    field_type = _field(value, "field_type", where, required=False)
    if field_type is not None and not (isinstance(field_type, str) and _NAME.fullmatch(field_type)):
        raise CapturePlanError(f"{where}: its field_type isn't a name")
    function = _field(value, "function", where, required=False)
    if function is None:
        function = "none"
    elif function not in ("none", "sha256") or not isinstance(function, str):
        raise CapturePlanError(f"{where}: its function isn't none or sha256")
    try:
        path = _record_path(value["path"])
    except ValueError as exc:
        raise CapturePlanError(f"{where}: {exc}") from None
    return ContextKey(name, path, function)


def _measure(value: Any, at: str) -> str:
    if not isinstance(value, dict):
        raise CapturePlanError(f"{at}: a measure isn't a JSON object")
    name = _field(value, "name", at, required=False)
    if not isinstance(name, str):
        raise CapturePlanError(f"{at}: a measure with no name that's a string")
    if not _NAME.fullmatch(name):
        raise CapturePlanError(f"{at}: measure {name}: its name isn't lowercase letters, digits and _, "
                               "from a letter, up to 32")
    where = f"{at}: measure {name}"
    combine = _field(value, "type", where, required=False)
    function = _field(value, "function", where, required=False)
    paths = _field(value, "paths", where, required=False)
    for field, found in (("type", combine), ("function", function), ("paths", paths)):
        if found is None:
            raise CapturePlanError(f"{where}: no {field}")
    if combine != "sum":
        raise CapturePlanError(f"{where}: its type is none the reference lists")
    if function not in ("size", "is_set") or not isinstance(function, str):
        raise CapturePlanError(f"{where}: its function is none the reference lists")
    if not isinstance(paths, list) or not paths:
        raise CapturePlanError(f"{where}: its paths aren't a list of one or more")
    for steps in paths:
        if function == "is_set" and steps == ["request"]:
            continue
        try:
            _record_path(steps)
        except ValueError as exc:
            raise CapturePlanError(f"{where}: {exc}") from None
    return name


def _record(value: Any, at: str) -> tuple[ContextKey, ...]:
    keys = _field(value, "context_keys", at)
    measures = _field(value, "measures", at)
    if not isinstance(keys, list) or not isinstance(measures, list):
        raise CapturePlanError(f"{at}: context_keys and measures are lists")
    read = tuple(_context_key(key, at) for key in keys)
    names = [measure_name for measure_name in (_measure(measure, at) for measure in measures)]
    for what, found in (("context key", [key.name for key in read]), ("measure", names)):
        repeated = sorted({name for name in found if found.count(name) > 1})
        if repeated:
            raise CapturePlanError(f"{at}: {what} {repeated[0]} appears twice")
    return read


def _entry(value: Any) -> Entry:
    if not isinstance(value, dict):
        raise CapturePlanError("an entry isn't a JSON object")
    entry_id = _string(value, "id", "an entry")
    at = f"entry {entry_id}"
    endpoint_id = _field(value, "endpoint_id", at, required=False)
    if endpoint_id is not None and (not isinstance(endpoint_id, str) or not 1 <= len(endpoint_id) <= 64):
        raise CapturePlanError(f"{at}: its endpoint_id isn't 1 to 64 characters")
    match = _field(value, "match", at)
    if not isinstance(match, list):
        raise CapturePlanError(f"{at}: its match isn't a list")
    record = _field(value, "record", at)
    if not isinstance(record, dict):
        raise CapturePlanError(f"{at}: its record isn't a JSON object")
    keys = _record(record, at)
    if not match:
        raise CapturePlanError(f"{at}: its match is empty")
    conditions = [_compile_condition(condition) for condition in match]
    refusal = next((condition.refusal for condition in conditions if condition.refusal), None)
    host = next((condition.operand for condition in conditions
                 if condition.refusal is None and condition.path == Path("host") and condition.op == "eq"
                 and isinstance(condition.operand, str)), None)
    # Stable: the request line's conditions before the body's.
    ordered = tuple(sorted(conditions, key=lambda condition: condition.reads_the_body))
    return Entry(entry_id, host, refusal, ordered, keys)


def _plan_of_bundle(document: Any) -> Any:
    """The plan in an older Rail Center's `GET /v1/dg-bundle` answer
    (RC-562; rail-center#427 renamed the route `GET /v1/capture-plan` and
    serves the plan bare): `{agent, content_hash,
    generated_at, plan}`, with no `schema_version` at its root. A document
    with one, or without a `plan`, is read as the plan itself. The bundle's
    `agent` is the pair the plan names, or the document isn't one plan."""
    if "schema_version" in document or "plan" not in document:
        return document
    plan = _field(document, "plan", "the bundle")
    if not isinstance(plan, dict):
        raise CapturePlanError("the bundle: its plan isn't a JSON object")
    named = _field(document, "agent", "the bundle")
    planned = _field(plan, "agent", "the plan")
    for name in ("host_id", "sandbox_name"):
        if _string(named, name, "the bundle's agent") != _string(planned, name, "agent"):
            raise CapturePlanError(f"the bundle's agent and its plan's differ in {name}")
    return plan


def parse_plan(raw: bytes) -> Plan:
    """A capture plan document as the proxy accepts it (`accept_plan`):
    its `schema_version`'s major, then its shape and ceilings, then its
    `redaction_version`. Raises `CapturePlanError` with why for one the
    proxy would refuse. The document is the plan, as Rail Center's
    `GET /v1/capture-plan` serves it, or an older `GET /v1/dg-bundle`
    answer carrying it (`_plan_of_bundle`); `sha256`
    is over the bytes as given."""
    if len(raw) > MAX_PLAN_BYTES:
        raise CapturePlanError(f"a capture plan is at most {MAX_PLAN_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
        document = json.loads(text, object_pairs_hook=_pairs_to_doc, parse_float=_plan_float,
                              parse_int=_plan_int, parse_constant=_refuse_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CapturePlanError(f"not a JSON capture plan: {exc}") from None
    if not isinstance(document, dict):
        raise CapturePlanError("a capture plan is a JSON object")
    document = _plan_of_bundle(document)
    declared = document.get("schema_version") if "schema_version" not in document.repeated else None
    version = _schema_version(declared)
    if version is not None and version[0] != SCHEMA_MAJOR:
        raise CapturePlanError(f"schema_version {declared} is a plan shape RailDash doesn't read; it reads "
                               f"{SCHEMA_MAJOR}.x")
    if _schema_version(_field(document, "schema_version", "the plan")) is None:
        raise CapturePlanError("the plan: schema_version isn't MAJOR.MINOR")
    content_hash = _string(document, "content_hash", "the plan")
    agent = _field(document, "agent", "the plan")
    host_id = _string(agent, "host_id", "agent")
    sandbox_name = _string(agent, "sandbox_name", "agent")
    plan_version = _unsigned(document, "plan_version", "the plan", _U64)
    redaction_version = _unsigned(document, "redaction_version", "the plan", _U64)
    window = _unsigned(document, "window_seconds", "the plan", _U32)
    budget = _field(document, "budget", "the plan")
    groups = _unsigned(budget, "max_groups_per_window", "budget", _U32)
    steps = _unsigned(budget, "max_steps_per_window", "budget", _U32)
    on_max = _field(budget, "on_max_groups", "budget")
    unsent = _unsigned(budget, "max_unsent_windows", "budget", _U32)
    entries = _field(document, "entries", "the plan")
    if not isinstance(entries, list):
        raise CapturePlanError("the plan: entries isn't a list")
    read = tuple(_entry(entry) for entry in entries)
    catch_all = _field(document, "catch_all", "the plan")
    catch_all_id = _string(catch_all, "id", "catch_all")
    catch_all_record = _field(catch_all, "record", "catch_all")
    if not isinstance(catch_all_record, dict):
        raise CapturePlanError("catch_all: its record isn't a JSON object")
    if on_max != "coarsen_to_catch_all":
        raise CapturePlanError("budget: on_max_groups isn't coarsen_to_catch_all")
    # `check_against_reference`.
    if plan_version == 0 or redaction_version == 0:
        raise CapturePlanError("plan_version and redaction_version are from 1")
    if not 60 <= window <= 86_400:
        raise CapturePlanError("window_seconds is outside 60 to 86400")
    if not 1 <= groups <= 100_000:
        raise CapturePlanError("max_groups_per_window is outside 1 to 100000")
    if steps != 0 and not groups <= steps <= 1_000_000:
        raise CapturePlanError("max_steps_per_window is neither 0 nor max_groups_per_window to 1000000")
    if unsent > 1_000:
        raise CapturePlanError("max_unsent_windows is above 1000")
    ids = [entry.id for entry in read] + [catch_all_id, OVERFLOW_ID]
    if "" in ids:
        raise CapturePlanError("a record's id is empty")
    repeated = next((one for index, one in enumerate(ids) if one in ids[:index]), None)
    if repeated is not None:
        raise CapturePlanError(f"record {repeated} appears twice")
    _record(catch_all_record, "catch_all")
    if redaction_version != REDACTION_VERSION:
        raise CapturePlanError(f"redaction_version {redaction_version}: its paths were redacted by another "
                               f"version of the redaction rule than RailDash's {REDACTION_VERSION}")
    summary = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "schema_version": declared,
        "content_hash": content_hash,
        "plan_version": plan_version,
        "agent": {"host_id": host_id, "sandbox_name": sandbox_name},
        "entries": len(read),
        "entries_refused": sum(1 for entry in read if entry.refusal),
        "keyed_entries": sum(1 for entry in read if account_keys_of(entry)),
    }
    return Plan(read, catch_all_id, summary)


def account_keys_of(entry: Entry) -> tuple[ContextKey, ...]:
    """An entry's context keys RailDash keys a call by: every one but those
    on the host, the method and the MCP tool, which name the call, not an
    account (the entry's match pins them, or they'd make every other
    method a second account)."""
    return tuple(key for key in entry.context_keys if key.path.kind not in ("host", "method", "mcp_tool"))


# ------------------------------------------------------------------ calls


def _parse_authority(authority: str) -> str | None:
    """`authority.rs`: the host, lowercased, one trailing dot and an IPv6
    address's brackets dropped; None for one that isn't a host."""
    import ipaddress

    if authority.startswith("["):
        address, sep, after = authority[1:].partition("]")
        if not sep or (after and not after.startswith(":")):
            return None
        try:
            # Python also reads a `%zone`, which an authority can't carry.
            if "%" in address:
                return None
            ipaddress.IPv6Address(address)
        except ValueError:
            return None
        host, port, ipv6 = address, (after[1:] if after else None), True
    else:
        host, sep, port_text = authority.partition(":")
        port, ipv6 = (port_text if sep else None), False
    host = host.lower() if host.isascii() else host
    if host.endswith("."):
        host = host[:-1]
    if not host:
        return None
    if port is not None:
        if not port or not port.isascii() or not port.isdigit() or not 0 < int(port) <= 65535:
            return None
    if not ipv6 and not all(label and _HOST_LABEL.fullmatch(label) for label in host.split(".")):
        return None
    return host


def _normalize_path(path: str) -> str:
    """`request_line.rs`'s `read_path`: `/` if empty, an unreserved
    character's escape decoded, every other escape's hex upper case, a
    `%` beginning none escaped."""
    if not path:
        return "/"
    out = []
    at = 0
    while at < len(path):
        char = path[at]
        if char != "%":
            out.append(char)
            at += 1
            continue
        hexes = path[at + 1:at + 3]
        if len(hexes) == 2 and all(digit in _HEX for digit in hexes):
            byte = int(hexes, 16)
            out.append(chr(byte) if byte in _UNRESERVED else f"%{hexes.upper()}")
            at += 3
        else:
            out.append("%25")
            at += 1
    return "".join(out)


def is_secret_token(value: str) -> bool:
    return _SECRET_SHAPES.fullmatch(value) is not None


def _segments(path: str) -> list[str]:
    return [segment for segment in path.split("/") if segment]


def _redact_segment(segment: str) -> str:
    def secret(text: str) -> bool:
        return is_secret_token(text) or len(text) >= 20

    if not any(char in segment for char in "%[]"):
        return REDACTED if secret(segment) else segment
    raw = segment.replace("%5D", "]").replace("%5d", "]").replace("%5B", "[").replace("%5b", "[")
    if raw == REDACTED or secret(raw):
        return REDACTED
    return raw.replace("[", "%5B").replace("]", "%5D")


def redact_path(path: str) -> str:
    """`redaction.rs`'s `redact_path`, RailMon's rule (version 1)."""
    return "".join("/" + _redact_segment(segment) for segment in _segments(path)) or "/"


@dataclass
class Call:
    """One call as a plan reads it: its request line and its body."""
    host: str | Marker
    method: str | Marker
    path: str
    redacted_path: str
    query: dict[str, list[str]]
    body: Any  # the root value, None for an empty body, or BODY_UNREAD
    unmatchable: bool
    _mcp: Any = None

    @classmethod
    def read(cls, authority: Any, method: Any, target: Any, body: Any) -> "Call":
        """From a call's authority, method, request target (path and
        query) and kept body, as RailDash stores them."""
        host: str | Marker = Marker(UNPARSEABLE)
        if isinstance(authority, str):
            found = _parse_authority(authority)
            if found is not None:
                host = found if len(found) <= MAX_HOST_CHARS else Marker(UNPARSEABLE)
        method = method if isinstance(method, str) and method in STANDARD_METHODS else Marker(OTHER_METHOD)
        target = target if isinstance(target, str) else ""
        if "://" in target:
            parts = urlsplit(target)
            target = parts.path + (f"?{parts.query}" if parts.query else "")
        if method == "CONNECT":
            target = "/"
        raw_path, _, rest = target.partition("?")
        query: dict[str, list[str]] = {}
        for name, value in parse_qsl(rest.split("#", 1)[0], keep_blank_values=True, errors="replace"):
            query.setdefault(name, []).append(value)
        path = _normalize_path(raw_path)
        unmatchable = (
            not path.startswith("/") or "#" in path or "[" in path or "]" in path or "%5B" in path
            or "%5D" in path or "%2F" in path or any(segment in (".", "..") for segment in path.split("/"))
            or "//" in path
        )
        return cls(host, method, path, redact_path(path), query, _read_body(body), unmatchable)

    @property
    def host_spelling(self) -> str:
        return self.host.spelling if isinstance(self.host, Marker) else self.host

    def mcp(self) -> Any:
        if self._mcp is None:
            self._mcp = _read_mcp(self.body)
        return self._mcp


def _json_number(text: str) -> _Number:
    return _Number(text)


def _object_pairs(pairs: list[tuple[str, Any]]) -> _Object:
    return _Object(pairs)


def _depth_ok(value: Any) -> bool:
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (list, dict)):
            if depth > MAX_NESTING:
                return False
            children = [child for _, child in item] if isinstance(item, _Object) else (
                list(item.values()) if isinstance(item, dict) else item)
            stack.extend((child, depth + 1) for child in children)
    return True


def _read_body(body: Any) -> Any:
    """The body's root value; None for none; `BODY_UNREAD` for a body
    that isn't JSON. RailMon keeps a JSON object parsed (a repeated key is
    then already gone) and any other body as `{"raw": text}`."""
    if body is None or body == "":
        return None
    if isinstance(body, dict) and set(body) == {"raw"} and isinstance(body["raw"], str):
        body = body["raw"]
    if isinstance(body, dict):
        return body if _depth_ok(body) else BODY_UNREAD
    if not isinstance(body, str):
        return BODY_UNREAD
    if body == "":
        return None
    text = body[1:] if body.startswith("﻿") else body
    try:
        value = json.loads(text, object_pairs_hook=_object_pairs, parse_int=_json_number,
                           parse_float=_json_number, parse_constant=_refuse_constant)
    except (ValueError, RecursionError):
        return BODY_UNREAD
    return value if _depth_ok(value) else BODY_UNREAD


def _members(node: Any) -> list[tuple[Any, Any]]:
    if isinstance(node, _Object):
        return list(node)
    if isinstance(node, dict):
        return list(node.items())
    return []


def _surrogate(text: str) -> bool:
    return any("\ud800" <= char <= "\udfff" for char in text)


def _fold(text: str) -> str:
    """`tree.rs`'s `fold_case`: per letter, upper then lower case, `İ` as `i`."""
    return "".join(lower.lower() for char in text.replace("İ", "i") for lower in char.upper())


def _get(node: Any, key: str) -> Any:
    """`tree.rs`'s `get`: the value under `key`, matched exactly;
    `AMBIGUOUS` if a key repeats with letter case ignored, or a key holds
    a NUL; `_ABSENT` if not there."""
    found: Any = _ABSENT
    seen = False
    folded = None
    for name, value in _members(node):
        if not isinstance(name, str) or "\0" in name:
            return AMBIGUOUS
        # A key that doesn't decode reads as no key sought to every reader.
        if _surrogate(name):
            continue
        if name != key:
            folded = _fold(key) if folded is None else folded
            if _fold(name) != folded:
                continue
        if seen:
            return AMBIGUOUS
        seen = True
        if name == key:
            found = value
    return found


def _walk(root: Any, steps: tuple[Any, ...]) -> Any:
    node = root
    for step in steps:
        if node is _ABSENT or node is AMBIGUOUS:
            return node
        if isinstance(step, str):
            node = _get(node, step)
        else:
            node = node[step] if isinstance(node, list) and not isinstance(node, _Object) and step < len(node) \
                else _ABSENT
    return _ABSENT if node is None else node


def _lookup(node: Any) -> Any:
    """A body value as a condition reads it (`read_node`)."""
    if node is _ABSENT or node is None:
        return _ABSENT
    if node is AMBIGUOUS:
        return AMBIGUOUS
    if isinstance(node, bool):
        return node
    if isinstance(node, _Number):
        return node
    if isinstance(node, (int, float)):
        return _Number(json.dumps(node))
    if isinstance(node, str):
        return AMBIGUOUS if _surrogate(node) else node
    if isinstance(node, _Object) or isinstance(node, dict):
        return _Object()  # an object: compared as none of the scalars
    if isinstance(node, list):
        return ("list", [_lookup(item) for item in node])
    return AMBIGUOUS


def _read_mcp(body: Any) -> Any:
    """`mcp.rs`: `("read", method, tool)`, `BODY_UNREAD` for a body that
    isn't JSON or is a batch, `AMBIGUOUS` for one readers differ on."""
    if body is None:
        return ("read", None, None)
    if body is BODY_UNREAD or (isinstance(body, list) and not isinstance(body, _Object)):
        return BODY_UNREAD
    method = _get(body, "method")
    params = _get(body, "params")
    name = params if params is _ABSENT or params is AMBIGUOUS else _get(params, "name")
    arguments = params if params is _ABSENT or params is AMBIGUOUS else _get(params, "arguments")
    if any(member is AMBIGUOUS for member in (method, params, name, arguments)):
        return AMBIGUOUS

    def text(member: Any) -> Any:
        if isinstance(member, str):
            return AMBIGUOUS if _surrogate(member) or "\0" in member else member
        return None

    method_text = text(method)
    if method_text is AMBIGUOUS:
        return AMBIGUOUS
    tool = text(name) if method_text == "tools/call" else None
    if tool is AMBIGUOUS:
        return AMBIGUOUS
    return ("read", method_text, tool)


def _resolve(path: Path, call: Call) -> tuple[Any, Any]:
    """`evaluate.rs`'s `resolve_request`: what `path` resolves to, and the
    body's node it was read from, if it was one."""
    kind = path.kind
    if kind == "host":
        return call.host, None
    if kind == "method":
        return call.method, None
    if kind == "path":
        if path.arg is None:
            return call.path, None
        segments = _segments(call.path)
        return (segments[path.arg] if path.arg < len(segments) else _ABSENT), None
    if kind == "redacted_path":
        if path.arg is None:
            return call.redacted_path, None
        segments = _segments(call.redacted_path)
        if path.arg >= len(segments):
            return _ABSENT, None
        segment = segments[path.arg]
        return (Marker(REDACTED) if segment == REDACTED else segment), None
    if kind == "query":
        values = call.query.get(path.arg, [])
        if path.index is not None:
            return (values[path.index] if path.index < len(values) else _ABSENT), None
        if not values:
            return _ABSENT, None
        return (values[0] if len(values) == 1 else ("list", list(values))), None
    if kind in ("mcp_method", "mcp_tool"):
        reading = call.mcp()
        if reading is BODY_UNREAD or reading is AMBIGUOUS:
            return reading, None
        found = reading[1] if kind == "mcp_method" else reading[2]
        return (_ABSENT if found is None else found), None
    if kind == "body":
        if call.body is BODY_UNREAD:
            return BODY_UNREAD, None
        if call.body is None:
            return _ABSENT, None
        node = _walk(call.body, path.arg)
        return _lookup(node), node
    # Never read by a match or a record.
    return _ABSENT, None


def _spelling(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, Marker):
        return value.spelling
    return None


def _equals(value: Any, operand: Any) -> bool:
    if isinstance(operand, float):
        return isinstance(value, _Number) and value.value == operand
    return _spelling(value) == operand


def _glob(pattern: str, value: str) -> bool:
    """`evaluate.rs`'s `matches_glob`: `*` the only metacharacter, each
    literal matched at its earliest place."""
    if "*" not in pattern:
        return pattern == value
    first, rest = pattern.split("*", 1)
    middle, last = rest.rsplit("*", 1) if "*" in rest else ("", rest)
    if not value.startswith(first) or not value.endswith(last) or len(first) + len(last) > len(value):
        return False
    remaining = value[len(first):len(value) - len(last)]
    for literal in middle.split("*"):
        found = remaining.find(literal)
        if found < 0:
            return False
        remaining = remaining[found + len(literal):]
    return True


def _verdict(condition: Condition, call: Call) -> str:
    """`holds`, `does_not_hold` or `untold`: one condition on the call."""
    value, _ = _resolve(condition.path, call)
    if value is AMBIGUOUS or value is BODY_UNREAD:
        return "untold"
    items = None
    if isinstance(value, tuple) and value and value[0] == "list":
        items = value[1]
        if any(item is AMBIGUOUS for item in items):
            return "untold"
    op, operand = condition.op, condition.operand
    scalar = isinstance(value, (str, Marker, _Number))
    if op == "existing":
        held = value is not _ABSENT
    elif op == "not_existing":
        held = value is _ABSENT
    elif op in ("eq", "ne"):
        every = (bool(items) and all(_equals(item, operand) for item in items)) if items is not None \
            else _equals(value, operand)
        held = every if op == "eq" else ((bool(items) if items is not None else scalar) and not every)
    elif op in ("lt", "lte", "gt", "gte"):
        if not isinstance(value, _Number):
            held = False
        elif op == "lt":
            held = value.value < operand
        elif op == "lte":
            held = value.value <= operand
        elif op == "gt":
            held = value.value > operand
        else:
            held = value.value >= operand
    elif op == "in":
        held = any(_equals(item, member) for item in items for member in operand) if items is not None \
            else any(_equals(value, member) for member in operand)
    elif op in ("contains", "not_contains"):
        if items is None:
            held = False
        else:
            found = any(_equals(item, operand) for item in items)
            held = found if op == "contains" else not found
    elif op == "matches":
        if items is not None:
            held = any(isinstance(item, str) and _glob(operand, item) for item in items)
        else:
            text = _spelling(value)
            held = text is not None and _glob(operand, text)
    else:
        held = False
    return "holds" if held else "does_not_hold"


def _answer(entry: Entry, call: Call) -> str:
    """An entry's "and" (`answer`): a condition that doesn't hold decides
    it; else one that can't be told leaves it untold."""
    answer = "holds"
    for condition in entry.conditions:
        verdict = _verdict(condition, call)
        if verdict == "does_not_hold":
            return verdict
        if verdict == "untold":
            answer = "untold"
    return answer


def take(plan: Plan, call: Call) -> Entry | None:
    """The entry that takes `call`, or None when the catch-all counts it
    (`CompiledPlan::walk`)."""
    if call.unmatchable:
        return None
    host = call.host_spelling
    for entry in plan.entries:
        if entry.host is not None and entry.host != host:
            continue
        if entry.refusal is not None:
            return None
        answer = _answer(entry, call)
        if answer == "holds":
            return entry
        if answer == "untold":
            return None
    return None


def context_values(keys: tuple[ContextKey, ...], call: Call) -> dict[str, str]:
    """`{name: text}` for each of `keys` where the proxy writes a value
    (`read_key`): a string, or a body's number or bool as written; with
    function `none` not one in a vendor key's shape or past 256
    characters, which the proxy writes as a loss. The text found, never
    its SHA-256: RailDash keys it with its own HMAC either way."""
    found: dict[str, str] = {}
    for key in keys:
        value, node = _resolve(key.path, call)
        if isinstance(value, str):
            text = value
        elif isinstance(value, bool) and key.path.kind == "body":
            text = "true" if value else "false"
        elif isinstance(value, _Number) and key.path.kind == "body":
            text = value.raw
        else:
            continue
        if key.function == "none" and key.path.kind != "host" and (
                is_secret_token(text) or len(text) > MAX_KEPT_CHARS):
            continue
        found[key.name] = text
    return found


def call_keys(plan: Plan | None, authority: Any, method: Any, target: Any, body: Any) -> dict[str, str] | None:
    """`{context key: text}` of the entry of `plan` that takes the call,
    its keys on the host, the method and the MCP tool left out
    (`account_keys_of`), and a value a sanitizer removed; None when no
    plan is given or no entry takes it (the catch-all counts it), so the
    caller falls back to its own."""
    if plan is None:
        return None
    call = Call.read(authority, method, target, body)
    entry = take(plan, call)
    if entry is None:
        return None
    # A value RailMon's sanitizer or RailDash removed is no account.
    return {name: text for name, text in context_values(account_keys_of(entry), call).items()
            if not _SANITIZED.fullmatch(text)}


def plan_entry_keys(plan: Plan | None, authority: Any, method: Any, target: Any, body: Any) -> tuple[str, ...] | None:
    """The names of the account keys of the entry that takes the call, or
    None when no entry takes it."""
    if plan is None:
        return None
    entry = take(plan, Call.read(authority, method, target, body))
    return None if entry is None else tuple(key.name for key in account_keys_of(entry))


def load(stored: Mapping[str, Any] | None) -> Plan | None:
    """A plan from its stored document text, None when there is none or it
    no longer parses."""
    if not stored or not isinstance(stored.get("document"), str):
        return None
    try:
        return parse_plan(stored["document"].encode("utf-8"))
    except CapturePlanError:
        return None
