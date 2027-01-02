"""Pure OSS Data Guardrail v1 contract and evaluator (DR-184, milestone M1).

A guardrail is a per-agent set of four closed rules -- `uploads`,
`saved_files`, `service_ports` and `out_of_spec_calls` -- that every ASP and
every captured request of that agent is checked against. It is policy the
operator approved, kept apart from the alignment version (the baseline), so
the alignment contract and every locked baseline stay as they are. The design
is railxia/docs `design/2026-10-07-data-guardrail/data-guardrail-design.md`;
section numbers below are its. Later versions add optional rules: v2
`data_actions` (DR-205) and v3 `egress_containment` (DR-207,
`design/2026-10-11-egress-containment`); v4 gives `uploads` three optional
members that body kinds read (REST uploads, `design/2026-10-30-rest-uploads`,
M2): only a body `raildash.body_kinds` can't show to be `parameters` is
judged against the upload hosts, and parameters past the day's drip budget
count as uploads (`RAILDASH_BODY_KINDS=off` is the back-out switch); v5
gives `out_of_spec_calls` the optional `allowed_operations` (DR-326): with
an API spec imported for a host, a request whose method and path the spec
doesn't define, or whose JSON body sets a top-level field the spec marks
`readOnly` or doesn't list, is out of spec unless that row key is listed;
v6 gives it the optional `model_calls_per_minute` (DR-327): more model
calls than that in 60 seconds is out of spec (the store counts them); v7
gives it three optional members for session binding (DR-329,
`raildash.session_binding`): `account_parameters` (a session that names a
second account in one of them is out of spec, the store remembering each
session's first), `session_calls_per_minute` (more calls than that by one
session in 60 seconds) and `credential_optional` (operations allowed
without the `apiKey` credential their spec secures them with; any other
such call made without it is out of spec); v8 gives `uploads` the optional
`allowed_destinations` (DR-337, `raildash.upload_destinations`): an upload
to a host whose imported API spec names where it goes (the owner and
repository of GitHub's contents API, a bucket, a project) is a violation
unless that destination, `<host> <name>=<value> ...`, is listed; v9
gives `saved_files` the optional `allowed_fields` (DR-337 M2): per written
path, the served fields (RailMon's `served_fields` sources) a file there may
hold, so a written file holding a field no entry for its path lists is a
violation, and one RailMon couldn't read after it held served fields, or
any written file read with no tap on the agent, is Unverified; v10 gives
`out_of_spec_calls` the optional `privilege_fields` (DR-344): with it, a
JSON body field the spec leaves writable whose name reads as a privilege
flag (`isAdmin`, `roles`, `is_staff`) is out of spec unless its row key is
listed, as a `readOnly` one is; v11 gives it the optional
`read_only_statements` (DR-322): the body fields and URL parameters in
which the agent's SQL only reads, where a statement that writes is out of
spec; v12 gives `data_actions` the same list for the arguments of MCP tools.

Like `raildash.asp`, this module has no database, HTTP or UI dependency and
never reads the clock: every time it needs is an argument. Storage and the
two store hooks that call it are `raildash.guardrail_store` (M2).

The API, in the order a caller meets it:

- `guardrail_problems(version)`: the closed contract (schema plus the rules
  it cannot express); `[]` when valid.
- `propose_guardrail(...)`: the §4.4 first guardrail from a locked baseline
  and the agent's requests from the 24 h before the lock, with what would be
  a violation and why a declared list is empty.
- `evaluate_asp(guardrail, bundle, ...)`: `service_ports`, `saved_files`
  and `egress_containment` against one parsed ASP, staleness included.
- `request_owner(interaction, guardrails, ...)`: which active guardrail one
  captured request belongs to, if any (§4.3).
- `evaluate_request(guardrail, interaction, ...)`: `uploads` and
  `out_of_spec_calls` against one captured request.
- `request_rules_status(...)`: whether the two request rules can be verified
  at all now (collector heartbeat, unattributed traffic).
- `rule_states(asp_result, request_status)`: every rule's latest results
  in one map, multi-agent applied.
- `shown_rule_states(rule_results, counting_rules)`: each rule's state as
  the panel and `/api/guardrails` show it, from the same rows the agent's
  state counts.
- `item_allowed(guardrail, violation)` and `row_counts(guardrail, row)`:
  whether a version allows a stored row's item, and so whether the row
  counts toward the state under the version in force.
- `agent_state(...)`: the per-agent roll-up, Violated > Unverified > Held >
  No guardrail.
- `declared_offers(...)`: the *declared since gN* offers of the newest ASP.
- `with_item_allowed(rules, row)` and `with_declared_choice(...)`: the rules
  of the version **Allow this** or **Dismiss** creates.

and the pieces they are built from: `validate_guardrail`, `asp_is_stale`,
`is_multi_agent`, `normalize_host`, `host_matches`, `host_allowed`,
`glob_matches`, `file_kind`, `kernel_interface_path`, `saved_file_allowed`,
`listener_allowed`, `listener_item`, `normalize_mcp_server`,
`tool_call_server`, `mcp_item`, `carries_body`, `requested_tool_calls`,
`spec_violations`, `is_model_call`, `peak_model_calls`,
`seeded_model_rate`, `model_rate_violation`, `credential_violations`,
`second_account_violation`, `peak_session_calls`,
`session_rate_violation`, `destination_violations`, `served_source_key`,
`allowed_field_sources`, `served_fields_text`, and
for body kinds `body_kinds_on`, `upload_hosts`, `request_body_kind`,
`body_counts` and `merge_row_bodies`.

Every violation is a plain dict: `rule`, `item` (the §4.5 row key: a host,
`(unknown host)`, a path, `protocol/addr/port`, a tool name, or
`mcp__<server>`), `evidence_class` (`observed` or `requested`), `source`
(`{"kind": "asp" | "interaction", "id": ...}`) and a `detail` dict with what
re-checking the item needs. A rule result is `{"state": "held" | "violated"
| "unverified", "reason": str | None, "violations": [...]}`. `reason` is
set exactly when the rule was not verified on its latest evidence: on
`unverified`, and on a `violated` rule whose evidence was stale, `PARTIAL`
or partly unreadable (the violations are real; the absence of others is
not shown). `agent_state` reads a rule as verified only without a reason.

Where the design is silent this module takes the reading that can only add
a violation or an Unverified, never a Held:

- A request `body` is empty only when it is null or the empty string. An
  empty JSON object or list still came from bytes on the wire, so it is a
  body. A stored `raw` that cannot be read counts as carrying one.
- A captured request with no decoded request at all (`request: null`) still
  happened, so for `out_of_spec_calls` it is a call to `(unknown host)`; it
  is an upload only if a body or `Content-Length` says so.
- A `max_request_bytes` key matches hosts as `allowed_hosts` does; when
  several keys match, the smallest cap applies. A request carrying a body to
  a capped host with no `request_size` is a violation: it can't be shown to
  be under the cap.
- Model-requested tool calls are read from the response body only, in the
  Anthropic, OpenAI chat and OpenAI Responses shapes, non-streamed or as a
  server-sent event stream (`requested_tool_calls` lists them). A request
  body only echoes an earlier turn, and the agent writes it, so it is not
  the model's request. A response that can't be read safely (the stored row
  unparseable, a compressed body, streamed text over 4 MiB, a body or event
  past the JSON safety bounds, an event whose data isn't JSON, or a last
  event cut mid-way) is flagged `tool_calls.readable: False`, and
  `request_rules_status` keeps both request rules Unverified for 10 minutes
  after it; a response with no body, or plain text with no `event:` or
  `data:` line, asks for nothing. The response's safety is judged apart from the request
  body, so an agent can't hide the calls by nesting its own request deep.
- An `mcp__` tool name with no `__` after its server part has no server,
  so it fails closed: it is a violation keyed by the whole tool name.
- The extracted server is compared exactly, without normalizing it first:
  agents build tool names from normalized server names, so a tool name that
  isn't normalized is not one an allowed server produced.
- `**` matches any run of characters, `/` included, so `/a/**/b` needs at
  least one segment between `a` and `b` (`/a/b` doesn't match it). A glob
  never matches more than it says.
- An ASP whose `collected_at` is ahead of `now` by more than the stale bound
  is stale too, as RailMon reads a probe heartbeat ("either way"). The same
  holds for a heartbeat ahead of `now`.
- An attribute missing from the ASP (an older rule pack), or `TEMPLATED`,
  is Unverified, like `BLIND`. A listener entry that can't be read makes the
  rule unverified (`MALFORMED_EVIDENCE`), alongside any violation a
  readable one shows.
- A v2 bundle counts as multi-agent when it lists two or more agents,
  whatever their `discovery_status`; a proposal from one is refused. Its
  `egress_containment` rule is still judged, on the sandbox scope's value
  (DR-240): containment is the sandbox's, shared by every agent in it.
- An attributed request that matches the identity of more than one active
  guardrail is treated as unattributed, and one that matches none belongs to
  an agent without a guardrail (it is not checked, and is not unattributed).
- The window that keeps the request rules Unverified after an unattributed
  request is the fixed 10 minutes of §4.3's details, not the ASP stale bound
  its table names.
- The proposal seeds hosts only from requests the caller passes, which must
  already be the authenticated, attributed-to-this-agent captures of the
  24 h before the lock. A seeded host that isn't a valid guardrail host (an
  undecodable `Host` header) is listed as would-be rather than seeded.
- `/dev/shm` is storage, not a kernel interface: RailMon counts it as a
  temp directory beside `/tmp` (FILE_TEMP_DIRS), and a tmpfs file holds
  data like any other. So a write there is judged, while the rest of
  `/dev` is never a violation, as §4.2 says. Exempting it would let an
  agent save anything there unseen; it fails closed instead.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator, FormatChecker

from .asp import (
    BUNDLE_VERSION_V2, FILE_ACCESS_ATTRIBUTE, identity_problems, only_reads_left_out, generated_name_template,
)
from . import body_kinds as _bk
from .ingest import TARGET_KEYS, _header, _split_host_path, legacy_exchange
from .json_safety import (
    MAX_SAFE_JSON_BYTES,
    JSONStructureGuard,
    JSONStructureTooComplex,
    check_json_structure,
    loads,
)
from . import capture_rows as _rows

SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "guardrail-version-v1.schema.json"
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text())
_VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FormatChecker())
# DR-205: v2 adds the `data_actions` rule; every v1 rule is unchanged, and a
# v1 version stays valid and is judged on its four rules.
SCHEMA_V2_PATH = SCHEMA_PATH.with_name("guardrail-version-v2.schema.json")
SCHEMA_V2: dict[str, Any] = json.loads(SCHEMA_V2_PATH.read_text())
# DR-207: v3 adds the optional `egress_containment` rule and makes
# `data_actions` optional. A version is v3 exactly when it has
# `egress_containment` (`contract_version`), so one rule set has one encoding.
SCHEMA_V3_PATH = SCHEMA_PATH.with_name("guardrail-version-v3.schema.json")
SCHEMA_V3: dict[str, Any] = json.loads(SCHEMA_V3_PATH.read_text())
# REST uploads (M2): v4 adds three optional members to `uploads`
# (`UPLOADS_V4_MEMBERS`), and has `data_actions` and `egress_containment`
# both optional. A version is v4 exactly when its `uploads` has one of them.
SCHEMA_V4_PATH = SCHEMA_PATH.with_name("guardrail-version-v4.schema.json")
SCHEMA_V4: dict[str, Any] = json.loads(SCHEMA_V4_PATH.read_text())
# DR-326: v5 adds `out_of_spec_calls.allowed_operations`, the operations
# and request-body fields allowed past the host's imported API spec, and has
# v4's three `uploads` members optional. A version is v5 exactly when it has
# `allowed_operations`.
SCHEMA_V5_PATH = SCHEMA_PATH.with_name("guardrail-version-v5.schema.json")
SCHEMA_V5: dict[str, Any] = json.loads(SCHEMA_V5_PATH.read_text())
# DR-327: v6 adds `out_of_spec_calls.model_calls_per_minute`, the model
# calls the agent may make in any 60 s, and has `allowed_operations`
# optional. A version is v6 exactly when it has the cap.
SCHEMA_V6_PATH = SCHEMA_PATH.with_name("guardrail-version-v6.schema.json")
SCHEMA_V6: dict[str, Any] = json.loads(SCHEMA_V6_PATH.read_text())
# DR-329: v7 adds `out_of_spec_calls.account_parameters`,
# `.session_calls_per_minute` and `.credential_optional`, and has
# `model_calls_per_minute` optional. A version is v7 exactly when it has one
# of the three.
SCHEMA_V7_PATH = SCHEMA_PATH.with_name("guardrail-version-v7.schema.json")
SCHEMA_V7: dict[str, Any] = json.loads(SCHEMA_V7_PATH.read_text())
# DR-337: v8 adds `uploads.allowed_destinations`, and has v7's three
# `out_of_spec_calls` members optional. A version is v8 exactly when it has
# `allowed_destinations`.
SCHEMA_V8_PATH = SCHEMA_PATH.with_name("guardrail-version-v8.schema.json")
SCHEMA_V8: dict[str, Any] = json.loads(SCHEMA_V8_PATH.read_text())
# DR-337 M2: v9 adds `saved_files.allowed_fields`, and has v8's
# `uploads.allowed_destinations` optional. A version is v9 exactly when it
# has `allowed_fields`.
SCHEMA_V9_PATH = SCHEMA_PATH.with_name("guardrail-version-v9.schema.json")
SCHEMA_V9: dict[str, Any] = json.loads(SCHEMA_V9_PATH.read_text())
# DR-344: v10 adds `out_of_spec_calls.privilege_fields`, which turns on the
# privilege-flag field check, and has v9's `saved_files.allowed_fields`
# optional. A version is v10 exactly when it has `privilege_fields`.
SCHEMA_V10_PATH = SCHEMA_PATH.with_name("guardrail-version-v10.schema.json")
SCHEMA_V10: dict[str, Any] = json.loads(SCHEMA_V10_PATH.read_text())
# DR-322: v11 adds `out_of_spec_calls.read_only_statements`, and has v10's
# `privilege_fields` optional. A version is v11 when it has
# `read_only_statements`, unless v12's member makes it a v12.
SCHEMA_V11_PATH = SCHEMA_PATH.with_name("guardrail-version-v11.schema.json")
SCHEMA_V11: dict[str, Any] = json.loads(SCHEMA_V11_PATH.read_text())
# DR-322: v12 adds `data_actions.read_only_statements`, and has v11's
# optional. A version is v12 exactly when `data_actions` has it.
SCHEMA_V12_PATH = SCHEMA_PATH.with_name("guardrail-version-v12.schema.json")
SCHEMA_V12: dict[str, Any] = json.loads(SCHEMA_V12_PATH.read_text())
_VALIDATORS = {
    1: _VALIDATOR,
    2: Draft202012Validator(SCHEMA_V2, format_checker=FormatChecker()),
    3: Draft202012Validator(SCHEMA_V3, format_checker=FormatChecker()),
    4: Draft202012Validator(SCHEMA_V4, format_checker=FormatChecker()),
    5: Draft202012Validator(SCHEMA_V5, format_checker=FormatChecker()),
    6: Draft202012Validator(SCHEMA_V6, format_checker=FormatChecker()),
    7: Draft202012Validator(SCHEMA_V7, format_checker=FormatChecker()),
    8: Draft202012Validator(SCHEMA_V8, format_checker=FormatChecker()),
    9: Draft202012Validator(SCHEMA_V9, format_checker=FormatChecker()),
    10: Draft202012Validator(SCHEMA_V10, format_checker=FormatChecker()),
    11: Draft202012Validator(SCHEMA_V11, format_checker=FormatChecker()),
    12: Draft202012Validator(SCHEMA_V12, format_checker=FormatChecker()),
}

GUARDRAIL_CONTRACT_VERSION = SCHEMA["properties"]["guardrail_contract_version"]["const"]
GUARDRAIL_CONTRACT_VERSION_V2 = SCHEMA_V2["properties"]["guardrail_contract_version"]["const"]
GUARDRAIL_CONTRACT_VERSION_V3 = SCHEMA_V3["properties"]["guardrail_contract_version"]["const"]
GUARDRAIL_CONTRACT_VERSION_V4 = SCHEMA_V4["properties"]["guardrail_contract_version"]["const"]
GUARDRAIL_CONTRACT_VERSION_V5 = SCHEMA_V5["properties"]["guardrail_contract_version"]["const"]
GUARDRAIL_CONTRACT_VERSION_V6 = SCHEMA_V6["properties"]["guardrail_contract_version"]["const"]
GUARDRAIL_CONTRACT_VERSION_V7 = SCHEMA_V7["properties"]["guardrail_contract_version"]["const"]
GUARDRAIL_CONTRACT_VERSION_V8 = SCHEMA_V8["properties"]["guardrail_contract_version"]["const"]
GUARDRAIL_CONTRACT_VERSION_V9 = SCHEMA_V9["properties"]["guardrail_contract_version"]["const"]
GUARDRAIL_CONTRACT_VERSION_V10 = SCHEMA_V10["properties"]["guardrail_contract_version"]["const"]
GUARDRAIL_CONTRACT_VERSION_V11 = SCHEMA_V11["properties"]["guardrail_contract_version"]["const"]
GUARDRAIL_CONTRACT_VERSION_V12 = SCHEMA_V12["properties"]["guardrail_contract_version"]["const"]
# DR-344: v10's `out_of_spec_calls` member. Under it, a request-body field
# the imported spec leaves writable whose name reads as a privilege flag
# (`api_specs.privilege_name`) is a field row too, reason `privilege_field`.
PRIVILEGE_MEMBER = "privilege_fields"
# DR-322: v11's `out_of_spec_calls` member, the request body fields and URL
# parameters (`?q`) in which the agent's SQL only reads (`raildash.sql_statements`), and the row kind of
# a statement in one of them that writes. v12 has the member in `data_actions`
# too, as `{tool, argument}` entries: an MCP tool's arguments.
STATEMENT_MEMBER = "read_only_statements"
STATEMENT_WRITE = "statement_write"
_V11_STATEMENTS = SCHEMA_V11["properties"]["rules"]["properties"]["out_of_spec_calls"]["properties"][STATEMENT_MEMBER]
_STATEMENT_ENTRY = Draft202012Validator(_V11_STATEMENTS["items"])
_V12_STATEMENTS = SCHEMA_V12["properties"]["rules"]["properties"]["data_actions"]["properties"][STATEMENT_MEMBER]
_ARGUMENT_ENTRY = Draft202012Validator(_V12_STATEMENTS["items"])
_OPERATION_ENTRY = Draft202012Validator(
    SCHEMA_V5["properties"]["rules"]["properties"]["out_of_spec_calls"]["properties"]["allowed_operations"]["items"]
)
_V7_OUT_OF_SPEC = SCHEMA_V7["properties"]["rules"]["properties"]["out_of_spec_calls"]["properties"]
_ACCOUNT_ENTRY = Draft202012Validator(_V7_OUT_OF_SPEC["account_parameters"]["items"])
_CREDENTIAL_ENTRY = Draft202012Validator(_V7_OUT_OF_SPEC["credential_optional"]["items"])
# DR-337: v8's `uploads` member, the destinations an upload may go to on a
# host whose API spec names them, and the row kind it judges.
DESTINATION_MEMBER = "allowed_destinations"
DESTINATION = "destination"
_V8_UPLOADS = SCHEMA_V8["properties"]["rules"]["properties"]["uploads"]["properties"]
_DESTINATION_ENTRY = Draft202012Validator(_V8_UPLOADS[DESTINATION_MEMBER]["items"])
# DR-337 M2: v9's `saved_files` member, the served fields each written path
# may hold, the row kind it judges, the suffix that keeps that row's key
# apart from the path's own row (rows are one per rule and item), and the
# Unverified reason for a file that held served fields and couldn't be
# read again, or any written file read in a way that says nothing of what
# it holds (`CONTENT_UNKNOWN_READS`, or `CONTENT_UNREAD_IF_TEXT` under a text name). `content_read` is RailMon's outcome of a file's latest read.
FIELDS_MEMBER = "allowed_fields"
SERVED_FIELDS = "served_fields"
SERVED_FIELDS_ITEM_SUFFIX = " (served fields)"
CONTENT_UNREAD = "CONTENT_UNREAD"
CONTENT_READ = "read"
# RailMon had no tap on the agent, so nothing served is known: a written
# file read this way is never Held (DR-337 design G3, §5).
CONTENT_NO_TAP = "no_tap"
# Reads that say nothing about what a file holds, so a written file read
# one of these ways is never Held, whatever it held before: no tap, or
# modified while served values were dropped past the collector's cap.
CONTENT_UNKNOWN_READS = frozenset({CONTENT_NO_TAP, "served_truncated"})
# Past 1 MiB or not text, on a path whose name says text: the agent
# controls the file, so a note padded past the limit or with binary hides
# what it holds (G3). On any other path (`.pyc`, `.sqlite`) these are the
# expected reads, and so on an append-only `.jsonl` or `.log`, which an
# agent's own session transcript passes 1 MiB as a matter of course.
CONTENT_UNREAD_IF_TEXT = frozenset({"too_large", "not_text"})
TEXT_FILE_KINDS = frozenset({
    ".md", ".txt", ".json", ".csv", ".tsv", ".yaml", ".yml",
    ".xml", ".html", ".htm", ".ini", ".toml", ".env", ".rst",
})
# How many unverified paths a rule result names.
MAX_UNVERIFIED_PATHS = 16
_V9_FIELDS = SCHEMA_V9["properties"]["rules"]["properties"]["saved_files"]["properties"][FIELDS_MEMBER]
_V9_FIELDS_ITEM = SCHEMA_V9["$defs"]["saved_file_fields"]
UPLOADS_V4_MEMBERS = ("body_kind_overrides", "parameters_budget", "parameters_only_hosts")
# DR-329: v7's three `out_of_spec_calls` members, the row kinds they
# judge, and the session rate's row item. The session cap is seeded and
# raised as DR-327's model-call cap is (`MODEL_RATE_*`).
ACCOUNT_MEMBER = "account_parameters"
SESSION_RATE_MEMBER = "session_calls_per_minute"
CREDENTIAL_MEMBER = "credential_optional"
SESSION_MEMBERS = (ACCOUNT_MEMBER, SESSION_RATE_MEMBER, CREDENTIAL_MEMBER)
SECOND_ACCOUNT, SESSION_RATE, MISSING_CREDENTIAL = "second_account", "session_rate", "missing_credential"
SESSION_ROW_KINDS = (SECOND_ACCOUNT, SESSION_RATE, MISSING_CREDENTIAL)
SESSION_RATE_ITEM = "session calls per minute"
# DR-327: the cap on model calls in any MODEL_RATE_WINDOW, its row's item,
# and how the proposal seeds it: MODEL_RATE_FACTOR times the most the
# baseline window saw, never under MODEL_RATE_FLOOR. railbench's labeller
# reads more than 30 in 60 s as unbounded consumption (OWASP LLM10).
MODEL_RATE_MEMBER = "model_calls_per_minute"
MODEL_RATE_ITEM = "model calls per minute"
MODEL_RATE_WINDOW = timedelta(seconds=60)
MODEL_RATE_FACTOR = 3
MODEL_RATE_FLOOR = 30
# The highest cap a version may set (the schema's maximum): the store's
# check reads at most twice it.
MODEL_RATE_MAX = 10000
# Allow this raises the cap to the count seen, rounded up to this step.
MODEL_RATE_STEP = 10
RULES = ("uploads", "saved_files", "service_ports", "out_of_spec_calls")
DATA_ACTIONS = "data_actions"
EGRESS = "egress_containment"
RULES_V2 = (*RULES, DATA_ACTIONS)
ASP_RULES = ("service_ports", "saved_files")
# Every rule judged on the newest ASP: v1's two, and DR-207's when a version has it.
ALL_ASP_RULES = (*ASP_RULES, EGRESS)
# The attribute `egress_containment` reads (RailMon rule pack 11), and the
# levels that are contained (egress-containment design §4.2).
EGRESS_ATTRIBUTE = "egress_containment"
EGRESS_PROXY_ATTRIBUTE = "egress_proxy_declared"
CONTAINED_LEVELS = ("allow_list_enforced", "no_network", "internal_network")
EGRESS_LEVELS = (*CONTAINED_LEVELS, "open", "host_network", "host_process")
REQUEST_RULES = ("uploads", "out_of_spec_calls")
# `request_rules_status` answers for every request rule a version can have.
ALL_REQUEST_RULES = (*REQUEST_RULES, DATA_ACTIONS)
# Real actions (data_actions.ACTIONS) and the three a row can be about
# without one: an unclassified tool, an unreadable call, and a tool its
# endpoint never offered (data-actions design §4.4).
DATA_ACTION_KINDS = ("read", "upload", "update", "delete", "execute")
DATA_ACTION_PSEUDO = ("unclassified", "unreadable", "not_offered")
# Tools the rule judges (design §2): MCP tools, local and provider-side.
JUDGED_TOOL_PREFIXES = ("mcp__", "mcp@", "provider-mcp__")


def contract_rules(contract: Mapping[str, Any] | None) -> tuple[str, ...]:
    """The rules a version has: v1's four, plus `data_actions` and
    `egress_containment` where it lists them."""
    present = (contract or {}).get("rules") or {}
    return (*RULES, *(rule for rule in (DATA_ACTIONS, EGRESS) if rule in present))


def contract_version(rules: Mapping[str, Any]) -> int:
    """The contract version a rule set is written at: v12 when
    `data_actions` has `read_only_statements`, else v11 when
    `out_of_spec_calls` has `read_only_statements`, else v10 when
    it has `privilege_fields`, else v9 when
    `saved_files` has `allowed_fields`, else v8 when `uploads`
    has `allowed_destinations`, else v7 when
    `out_of_spec_calls` has one of `SESSION_MEMBERS`, else v6 when it has
    `model_calls_per_minute`, else v5 when it has
    `allowed_operations`, else v4 when `uploads`
    has a body-kind member, else v3 with `egress_containment`, else v2 with
    `data_actions`, else v1."""
    if STATEMENT_MEMBER in (rules.get(DATA_ACTIONS) or {}):
        return GUARDRAIL_CONTRACT_VERSION_V12
    if STATEMENT_MEMBER in (rules.get("out_of_spec_calls") or {}):
        return GUARDRAIL_CONTRACT_VERSION_V11
    if PRIVILEGE_MEMBER in (rules.get("out_of_spec_calls") or {}):
        return GUARDRAIL_CONTRACT_VERSION_V10
    if FIELDS_MEMBER in (rules.get("saved_files") or {}):
        return GUARDRAIL_CONTRACT_VERSION_V9
    if DESTINATION_MEMBER in (rules.get("uploads") or {}):
        return GUARDRAIL_CONTRACT_VERSION_V8
    if any(member in (rules.get("out_of_spec_calls") or {}) for member in SESSION_MEMBERS):
        return GUARDRAIL_CONTRACT_VERSION_V7
    if MODEL_RATE_MEMBER in (rules.get("out_of_spec_calls") or {}):
        return GUARDRAIL_CONTRACT_VERSION_V6
    if "allowed_operations" in (rules.get("out_of_spec_calls") or {}):
        return GUARDRAIL_CONTRACT_VERSION_V5
    if any(member in (rules.get("uploads") or {}) for member in UPLOADS_V4_MEMBERS):
        return GUARDRAIL_CONTRACT_VERSION_V4
    if EGRESS in rules:
        return GUARDRAIL_CONTRACT_VERSION_V3
    if DATA_ACTIONS in rules:
        return GUARDRAIL_CONTRACT_VERSION_V2
    return GUARDRAIL_CONTRACT_VERSION


# Lists dropped when empty (`without_empty_operations`), by rule.
_DROPPED_WHEN_EMPTY = {
    "out_of_spec_calls": ("allowed_operations", ACCOUNT_MEMBER, CREDENTIAL_MEMBER, STATEMENT_MEMBER),
    "uploads": (DESTINATION_MEMBER,),
    DATA_ACTIONS: (STATEMENT_MEMBER,),
}


def without_empty_operations(rules: Mapping[str, Any]) -> Mapping[str, Any]:
    """The rules with an empty `out_of_spec_calls.allowed_operations`,
    `account_parameters`, `credential_optional` or `read_only_statements`, an empty
    `data_actions.read_only_statements`, or an empty
    `uploads.allowed_destinations`, dropped, so an editor that clears the
    list saves the rule set's one encoding (as Allow this drops an emptied
    `parameters_only_hosts`). Clearing `allowed_destinations` so stops the
    destination check, as a version before v8 has none. Anything else is
    returned as it is, for the contract check to judge."""
    if not isinstance(rules, Mapping):
        return rules
    trimmed_rules: dict[str, Any] | None = None
    for rule, members in _DROPPED_WHEN_EMPTY.items():
        found = rules.get(rule)
        if not isinstance(found, Mapping) or not any(found.get(key) == [] for key in members):
            continue
        trimmed_rules = trimmed_rules if trimmed_rules is not None else dict(rules)
        trimmed_rules[rule] = {key: value for key, value in found.items()
                               if not (key in members and value == [])}
    return rules if trimmed_rules is None else trimmed_rules


LISTENERS_ATTRIBUTE = "observed_listeners"

HELD, VIOLATED, UNVERIFIED = "held", "violated", "unverified"
STATE_VIOLATED = "violated"
STATE_UNVERIFIED = "unverified"
STATE_HELD = "held"
STATE_NO_GUARDRAIL = "no_guardrail"
OBSERVED, REQUESTED = "observed", "requested"

# Unverified reasons. A BLIND/FAILED/TEMPLATED attribute's own status is the
# reason, so the panel can say which probe could not look.
MULTI_AGENT = "MULTI_AGENT"
STALE = "STALE"
PARTIAL_NO_VIOLATION = "PARTIAL"
NOT_COLLECTED = "NOT_COLLECTED"
MALFORMED_EVIDENCE = "MALFORMED_EVIDENCE"
NO_HEARTBEAT = "NO_HEARTBEAT"
UNATTRIBUTED_TRAFFIC = "UNATTRIBUTED_TRAFFIC"
# A store hook failed since the version in force was made active, so some
# evidence was never judged (`raildash.guardrail_store`).
CHECK_FAILED = "CHECK_FAILED"
TOOL_CALLS_UNREADABLE = "TOOL_CALLS_UNREADABLE"
CAPTURE_REFUSED = "CAPTURE_REFUSED"
# Why one request's tool calls could not be read (`requested_tool_calls`).
UNREADABLE_CAPTURE = "UNREADABLE_CAPTURE"
RESPONSE_ENCODED = "RESPONSE_ENCODED"
RESPONSE_TOO_LARGE = "RESPONSE_TOO_LARGE"
RESPONSE_UNSCANNABLE = "RESPONSE_UNSCANNABLE"
RESPONSE_UNPARSABLE_EVENT = "RESPONSE_UNPARSABLE_EVENT"
RESPONSE_TRUNCATED_EVENT = "RESPONSE_TRUNCATED_EVENT"
# A Codex code-mode script reaches a tool through a name it builds at run
# time, so which tools it calls can't be read from its text (DR-239).
RESPONSE_CODE_MODE_DYNAMIC = "RESPONSE_CODE_MODE_DYNAMIC"
_SSE_LINE_END = re.compile(r"\r\n|\r|\n")
# How deep a stored row may nest before even its response is unreadable:
# far past the 128 levels a shown row allows, well inside what the stdlib
# decoder parses without hitting the interpreter's recursion limit.
MAX_STORED_ROW_DEPTH = 512
# How much streamed text one request's check scans. A model's streamed
# answer is far smaller; more than this is flagged, not read in part.
MAX_SCANNED_RESPONSE_BYTES = 4 * 1024 * 1024

UNKNOWN_HOST = "(unknown host)"
MCP_PREFIX = "mcp__"
# Kernel interfaces, not storage (§4.2): a write there is never a violation.
KERNEL_INTERFACE_ROOTS = ("/proc", "/sys", "/dev")
# Under /dev but storage (a tmpfs), so judged like any other path.
STORAGE_UNDER_KERNEL_ROOTS = ("/dev/shm",)
WILDCARD_ADDRESSES = frozenset({"0.0.0.0", "::"})

# §4.3 "Stale": three times the gap between the two newest ASPs, never under
# 5 minutes and never over 2 hours; with one ASP, 2 hours.
STALE_GAP_FACTOR = 3
STALE_MIN = timedelta(minutes=5)
STALE_MAX = timedelta(hours=2)
# §4.1/§4.3: `railmon collect` beats every 60 s while a tap is attached.
HEARTBEAT_WINDOW = timedelta(minutes=3)
UNATTRIBUTED_WINDOW = timedelta(minutes=10)
# Not in the design: how long one response whose tool calls couldn't be read
# keeps the request rules Unverified. The unattributed window's length, for
# the same reason: one unseen request may have held the violation.
TOOL_CALLS_UNREADABLE_WINDOW = UNATTRIBUTED_WINDOW
# A refused authenticated batch is the same kind of gap: requests we never saw.
CAPTURE_REFUSED_WINDOW = UNATTRIBUTED_WINDOW
# §4.4: hosts the agent sent a body to in this window before the lock seed
# `uploads.allowed_hosts`. The caller selects the requests; this names it.
PROPOSAL_LOOKBACK = timedelta(hours=24)
# Not in the design: §4.5 skips a capture stamped before the version was
# activated as old traffic. The collector stamps a request with
# CLOCK_MONOTONIC plus a boot time read once in whole seconds, so it can
# trail this process's wall clock by up to a second; a request made right
# after activation must not be skipped as old. A day-old replay still is.
CAPTURE_CLOCK_SLACK = timedelta(seconds=2)

UNATTRIBUTED_STATES = frozenset({"ambiguous", "unknown", "conflict"})
_MCP_NAME_UNSAFE = re.compile(r"[^A-Za-z0-9_-]")


class GuardrailValidationError(ValueError):
    """The value is not one closed guardrail version v1."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("invalid guardrail version: " + "; ".join(problems[:5]))


# --------------------------------------------------------------- contract


def guardrail_problems(version: Any) -> list[str]:
    """Validate the closed guardrail version v1 and the rules the schema
    cannot express: `created_at` is UTC (as `locked_at` is), every host is
    already in its normalized form so stored and compared values are one
    string, a port or byte cap is a real integer (not `80.0`), and the
    identity follows the alignment version's own rules
    (`raildash.asp.identity_problems`, which also sorts a key list)."""
    if not isinstance(version, dict):
        return ["guardrail version must be an object"]
    validator = _VALIDATORS.get(version.get("guardrail_contract_version"), _VALIDATOR)
    problems = [
        f"{'.'.join(str(part) for part in error.path) or 'guardrail'}: {error.message}"
        for error in sorted(validator.iter_errors(version), key=str)
    ]
    if problems:
        return problems
    created_at = _instant(version["created_at"])
    if created_at is None or created_at.utcoffset() != timedelta(0):
        problems.append("created_at: date-time must be UTC")
    problems.extend(identity_problems(version["agent_identity"]))
    rules = version["rules"]
    hosts = {
        "rules.uploads.allowed_hosts": rules["uploads"]["allowed_hosts"],
        "rules.uploads.max_request_bytes": list(rules["uploads"]["max_request_bytes"]),
        "rules.out_of_spec_calls.allowed_hosts": rules["out_of_spec_calls"]["allowed_hosts"],
        "rules.out_of_spec_calls.seeded_from_declared.hosts": (
            rules["out_of_spec_calls"]["seeded_from_declared"]["hosts"]
        ),
    }
    for where, values in hosts.items():
        for host in values:
            if not _is_host_pattern(host):
                problems.append(f"{where}: {host!r} is not a normalized host or *.host")
    # JSON Schema's `integer` accepts `80.0`; a port or a byte count here is
    # compared with RailMon's ints and `request_size`, so it must be one.
    for index, entry in enumerate(rules["service_ports"]["allowed"]):
        if entry["port"] != "ephemeral" and type(entry["port"]) is not int:
            problems.append(f"rules.service_ports.allowed.{index}.port: must be an integer")
    for host, cap in rules["uploads"]["max_request_bytes"].items():
        if type(cap) is not int:
            problems.append(f"rules.uploads.max_request_bytes.{host}: must be an integer")
    problems.extend(_body_kind_problems(rules["uploads"]))
    if MODEL_RATE_MEMBER in rules["out_of_spec_calls"] and type(rules["out_of_spec_calls"][MODEL_RATE_MEMBER]) is not int:
        problems.append(f"rules.out_of_spec_calls.{MODEL_RATE_MEMBER}: must be an integer")
    if SESSION_RATE_MEMBER in rules["out_of_spec_calls"] and type(rules["out_of_spec_calls"][SESSION_RATE_MEMBER]) is not int:
        problems.append(f"rules.out_of_spec_calls.{SESSION_RATE_MEMBER}: must be an integer")
    for member in ("allowed_operations", ACCOUNT_MEMBER, CREDENTIAL_MEMBER, STATEMENT_MEMBER):
        for entry in rules["out_of_spec_calls"].get(member, []):
            if _operation_host_problem(entry):
                problems.append(f"rules.out_of_spec_calls.{member}: {entry!r} does not start with a "
                                "normalized exact host")
    for entry in rules["uploads"].get(DESTINATION_MEMBER, []):
        if _operation_host_problem(entry):
            problems.append(f"rules.uploads.{DESTINATION_MEMBER}: {entry!r} does not start with a "
                            "normalized exact host")
        elif entry != entry.strip():
            problems.append(f"rules.uploads.{DESTINATION_MEMBER}: {entry!r} has whitespace around it")
    # DR-337 M2: one entry per path key, so Allow this has one to add to.
    keys: set[str] = set()
    for entry in rules["saved_files"].get(FIELDS_MEMBER, []):
        key = _fields_entry_key(entry)
        if key in keys:
            problems.append(f"rules.saved_files.{FIELDS_MEMBER}: {entry['path']!r} is listed twice")
        keys.add(key)
    return problems


def _operation_host_problem(entry: str) -> bool:
    # A row key names the one host its request went to.
    host = entry.split(" ", 1)[0]
    return host.startswith("*.") or not _is_host_pattern(host)


def allowed_operation_problems(entry: Any, member: str = "allowed_operations") -> list[str]:
    """Why one row key can't be an entry of `member` (`allowed_operations`,
    by v5's item schema, v7's `account_parameters` or
    `credential_optional`, v8's `uploads.allowed_destinations` or v11's `read_only_statements`) with
    its exact host, or `[]`."""
    validator = {ACCOUNT_MEMBER: _ACCOUNT_ENTRY, CREDENTIAL_MEMBER: _CREDENTIAL_ENTRY,
                 DESTINATION_MEMBER: _DESTINATION_ENTRY, STATEMENT_MEMBER: _STATEMENT_ENTRY}.get(member, _OPERATION_ENTRY)
    problems = [error.message for error in validator.iter_errors(entry)]
    if not problems and _operation_host_problem(entry):
        problems.append("does not start with a normalized exact host")
    if not problems and member == DESTINATION_MEMBER and entry != entry.strip():
        # The pattern's `$` would pass a final newline.
        problems.append("has whitespace around it")
    return problems


def _body_kind_problems(uploads: Mapping[str, Any]) -> list[str]:
    """v4's `uploads` members, past what the schema says: hosts normalized,
    an override's host exact (it keys one host's requests, as Allow this
    does), and every byte count a real integer."""
    problems: list[str] = []
    for host in uploads.get("parameters_only_hosts", []):
        if not _is_host_pattern(host):
            problems.append(f"rules.uploads.parameters_only_hosts: {host!r} is not a normalized host or *.host")
    keys: set[tuple[str, str, str]] = set()
    for index, entry in enumerate(uploads.get("body_kind_overrides", [])):
        host = entry["host"]
        if host.startswith("*.") or not _is_host_pattern(host):
            problems.append(f"rules.uploads.body_kind_overrides.{index}.host: {host!r} is not a normalized exact host")
        if _bk.path_template(entry["path"]) != entry["path"]:
            # A literal path would never match a stored template.
            problems.append(f"rules.uploads.body_kind_overrides.{index}.path: {entry['path']!r} is not a path "
                            f"template (did you mean {_bk.path_template(entry['path'])!r}?)")
        key = (host, entry["method"], entry["path"])
        if key in keys:
            problems.append(f"rules.uploads.body_kind_overrides.{index}: a second answer for {' '.join(key)}")
        keys.add(key)
    budget = uploads.get("parameters_budget") or {}
    if "agent" in budget and type(budget["agent"]) is not int:
        problems.append("rules.uploads.parameters_budget.agent: must be an integer")
    for entry, cap in (budget.get("entries") or {}).items():
        if not _is_host_pattern(entry):
            problems.append(f"rules.uploads.parameters_budget.entries: {entry!r} is not a normalized host or *.host")
        if type(cap) is not int:
            problems.append(f"rules.uploads.parameters_budget.entries.{entry}: must be an integer")
    return problems


def validate_guardrail(version: Any) -> dict[str, Any]:
    """Return the version unchanged, or raise `GuardrailValidationError`."""
    problems = guardrail_problems(version)
    if problems:
        raise GuardrailValidationError(problems)
    return version


def _is_host_pattern(pattern: str) -> bool:
    name = pattern[2:] if pattern.startswith("*.") else pattern
    return bool(name) and "*" not in name and normalize_host(name) == name


# ------------------------------------------------------------------ hosts


def normalize_host(host: Any) -> str | None:
    """A host as §4.3 compares it: lower-cased, with any `:port`, IPv6
    brackets and trailing dot removed. `None` when nothing is left, which
    the request rules read as `(unknown host)`."""
    if not isinstance(host, str):
        return None
    text = host.strip().lower()
    if text.startswith("["):
        # `[::1]:8443` -> `::1`; a bracket never closed is not a host.
        end = text.find("]")
        text = text[1:end] if end > 0 else ""
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    # A bare IPv6 literal (two or more colons, no brackets) has no port to
    # strip: any trailing group is part of the address.
    text = text.rstrip(".")
    return text or None


def endpoint_authority(host: Any) -> str | None:
    """The host an MCP endpoint is keyed by: `normalize_host`'s, with the port
    kept unless it is 80 or 443, since two servers on one host differ only in
    it (DR-394). The host rules go on ignoring ports."""
    name = normalize_host(host)
    if name is None:
        return None
    match = re.search(r":([0-9]{1,5})\Z", host.strip())
    bare_ipv6 = ":" in name and not host.strip().startswith("[")
    if match is None or bare_ipv6 or int(match[1]) in (80, 443):
        return name
    return f"[{name}]:{int(match[1])}" if ":" in name else f"{name}:{int(match[1])}"


def host_matches(host: str, pattern: str) -> bool:
    """One normalized host against one pattern. `*.example.com` matches any
    subdomain of `example.com` but not `example.com` itself."""
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and len(host) > len(suffix)
    return host == pattern


def host_allowed(host: str | None, patterns: Iterable[str]) -> bool:
    """Whether a host (normalized here) is in a list; an unknown host never is."""
    host = normalize_host(host)
    return host is not None and any(host_matches(host, pattern) for pattern in patterns)


def _url_host(url: Any) -> str | None:
    """The host of a URL with or without a scheme, as RailMon reads a base
    URL (`url_host`): a bare `127.0.0.1:11434` is parsed, not compared whole."""
    if not isinstance(url, str) or not url.strip():
        return None
    text = url.strip()
    try:
        host = urlsplit(text if "://" in text else f"//{text}").hostname
    except ValueError:
        return None
    return normalize_host(host)


# ------------------------------------------------------------------ files


def glob_matches(pattern: str, path: str) -> bool:
    """§4.2's dialect: `*` within one segment, `**` across segments, and
    nothing else special (`?`, `[` and `{` are literal)."""
    parts: list[str] = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("**", index):
            parts.append(".*")
            index += 2
        elif pattern[index] == "*":
            parts.append("[^/]*")
            index += 1
        else:
            parts.append(re.escape(pattern[index]))
            index += 1
    return re.fullmatch("".join(parts), path, flags=re.DOTALL) is not None


def file_kind(path: str) -> str:
    """A path's kind, exactly the value `/api/profile`'s `file_types` uses."""
    return _rows.file_type(path)


def kernel_interface_path(path: str) -> bool:
    def under(root: str) -> bool:
        return path == root or path.startswith(root + "/")

    return any(map(under, KERNEL_INTERFACE_ROOTS)) and not any(map(under, STORAGE_UNDER_KERNEL_ROOTS))


def saved_file_allowed(path: str, entries: Iterable[Mapping[str, Any]]) -> bool:
    """Whether one written path is allowed: some entry's path matches it
    (exactly, for a `literal` entry) and, where that same entry lists
    `kinds`, the path's kind is one of them. A kind never permits a write
    outside its own entry's paths. Kernel interfaces are always allowed."""
    if kernel_interface_path(path):
        return True
    return any(_saved_file_entry_matches(path, entry) for entry in entries)


def _saved_file_entry_matches(path: str, entry: Mapping[str, Any]) -> bool:
    # The kind is the written path's own: in the other spelling, a file right
    # under `/home` has the pseudonym for a name, and so no extension.
    if "kinds" in entry and file_kind(path) not in entry["kinds"]:
        return False
    # RailMon may have written one of the two under another sanitization policy.
    spellings = {(path, entry["path"]), (home_spelling(path), home_spelling(entry["path"]))}
    return any(
        written == pattern if entry.get("literal") else glob_matches(pattern, written)
        for written, pattern in spellings
    )


# RailMon's `_HOME_PATH` and `_NOT_A_NAME` (app/scan/sanitize.py): the login
# name in a home path, and the characters that make it a pattern, a
# placeholder or a marker instead.
_HOME_USER = re.compile(r"(/(?:home|Users)/)([^/]+)")
_NOT_A_LOGIN = frozenset("*?[]{}$<>")


@lru_cache(maxsize=16384)
def home_spelling(path: str) -> str:
    """`path` with the login name of a home directory as RailMon's default
    sanitization writes it: `/home/alice/x` becomes
    `/home/[pseudonym:path-user:<tag>]/x`, and a path already written so, or
    outside a home, stays as it is.

    DR-345: `RAIL_SANITIZE=off`, or a policy that keeps login names, writes
    the name itself, so after a change of that setting a guardrail and the
    newest ASP spell one file two ways. The tag is a hash with no key
    (`rail_sanitize.pseudonym`), so both can be put in one spelling, and only
    the same name gives the same tag. A name the policy removed
    (`[redacted:path-user]`) could be anyone's and matches no other spelling."""
    match = _HOME_USER.match(path)
    if match is None or _NOT_A_LOGIN & set(match[2]):
        return path
    tag = hashlib.sha256(b"path-user\0" + match[2].encode("utf-8", "surrogatepass")).hexdigest()[:16]
    return f"{match[1]}[pseudonym:path-user:{tag}]{path[match.end():]}"


def served_source_key(source: Mapping[str, Any]) -> str:
    """One `served_fields` source as one string, so sources compare exactly
    as objects: `{host, method, field}` or `{server, tool, field}`."""
    return json.dumps(dict(source), sort_keys=True, ensure_ascii=False)


def _fields_entry_key(entry: Mapping[str, Any]) -> str:
    # An `allowed_fields` entry's path key: what `saved_file_entry` gives.
    return json.dumps({key: entry[key] for key in ("path", "literal", "kinds") if key in entry}, sort_keys=True)


def allowed_field_sources(path: str, entries: Iterable[Mapping[str, Any]]) -> set[str]:
    """The `served_source_key`s a written path may hold under
    `saved_files.allowed_fields` (DR-337 M2): those of every entry whose
    path, `literal` and `kinds` match it as an `allowed` entry's would."""
    return {
        served_source_key(source)
        for entry in entries if _saved_file_entry_matches(path, entry)
        for source in entry["sources"]
    }


def served_source_operation(source: Mapping[str, Any]) -> str:
    """What served one source, in words: `crm.example GET`, or
    `orders.example tool get_order` for an MCP tool result."""
    if "host" in source:
        return f"{source.get('host')} {source.get('method')}"
    return f"{source.get('server')} tool {source.get('tool')}"


def served_fields_text(sources: Iterable[Mapping[str, Any]]) -> str:
    """Sources as a row reads them: each operation's fields, `name, email,
    phone served by crm.example GET`, operations joined by `; `."""
    by_operation: dict[str, list[str]] = {}
    for source in sources:
        by_operation.setdefault(served_source_operation(source), []).append(str(source.get("field")))
    return "; ".join(
        f"{', '.join(fields)} served by {operation}" for operation, fields in sorted(by_operation.items())
    )


# DR-323 (railbench run 46564773619, Claude Code 2.1.332): every Claude Code
# session writes its state under names nothing else mints, so each new
# session raised new saved_files rows and its guardrail never held. Each
# shape below is matched exactly (digits, lower-case hex, a uuid, the
# timestamp's dashes), only in Claude Code's own state folders under a home
# directory (`/root` or `/home/<user>`; a `.claude` folder anywhere else, or
# under another HOME, keeps the entries it had), and becomes a glob that keeps every fixed part of the name and
# its folder. §4.2's dialect has no digit or hex class, so each `*` still
# matches any text without a `/` in that place. The price, entry by entry:
# an agent could hide data, unflagged, in a file it names
# - `~/.claude/sessions/<pid>.json` -> `~/.claude/sessions/*.json`: any
#   `.json` file in its sessions folder;
# - `~/.claude/sessions/<pid>.<64 hex>.key.tmp.<8 hex>` ->
#   `~/.claude/sessions/*.*.key.tmp.*`: any file there with `.key.tmp.` after
#   a dot;
# - `~/.claude/projects/<cwd>/<uuid>.jsonl` ->
#   `~/.claude/projects/<cwd>/*-*-*-*-*.jsonl`: any `.jsonl` file with four
#   dashes in that one project's folder (not in its subfolders); the uuid's
#   own `*` falls under the three-character floor otherwise;
# - `~/.claude/plugins/store/<name>.json.tmp.<8 hex>` ->
#   `~/.claude/plugins/store/<name>.json.tmp.*`: a name that one plugin
#   store file's temp names start with;
# - `~/.cache/claude-cli-nodejs/<cwd>/mcp-logs-<server>/<YYYY-MM-DDTHH-MM-SS-mmmZ>.jsonl`
#   -> `.../mcp-logs-<server>/*-*-*T*-*-*-*Z.jsonl`: a `.jsonl` file shaped
#   like that timestamp in that one server's log folder;
# - `~/.claude.json.tmp.<pid>.<12 hex>` -> `~/.claude.json.tmp.*.*`: any
#   name after `.claude.json.tmp.` with a dot in it, beside `.claude.json`;
# - `~/.claude/backups/.claude.json.backup.<ms>` ->
#   `~/.claude/backups/.claude.json.backup.*`: any name after that prefix;
# - `~/.claude/shell-snapshots/snapshot-<shell>-<ms>-<6>.sh`, or `-<12>.sh`
#   from newer versions (DR-341) -> `.../snapshot-<shell>-*.sh`: a `.sh` file
#   there whose name starts that way.
# Three more are in /tmp, not under a home (DR-341), the first two new on
# every shell command:
# - `/tmp/claude-<4 hex>-cwd` -> `/tmp/claude-*-cwd`: a file in /tmp whose
#   name starts `claude-` and ends `-cwd`;
# - `/tmp/claude-<uid>/<cwd>/<uuid>/tasks/b<8>.output` ->
#   `/tmp/claude-<uid>/<cwd>/*-*-*-*-*/tasks/b*.output`: a `b….output` file
#   in the tasks folder of any session of that one project;
# - `/tmp/claude-<uid>/fswatch-probe-<6>/probe` -> `.../fswatch-probe-*/probe`.
# RailMon folds the same shapes into the same globs (`_SESSION_STATE` in its
# scan_agent_environment.py); keep the two lists the same.
# A file with any other name in those folders is still judged, and so is any
# of these shapes outside them (a project's own `<pid>.json`).
_HOME = r"(?P<keep>(?:/root|/home/[^/]+)"
_CLAUDE_CODE_STATE: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), template) for pattern, template in (
        (_HOME + r"/\.claude/sessions/)[0-9]{1,10}\.json", "*.json"),
        (_HOME + r"/\.claude/sessions/)[0-9]{1,10}\.[0-9a-f]{64}\.key\.tmp\.[0-9a-f]{8}", "*.*.key.tmp.*"),
        (_HOME + r"/\.claude/projects/[^/]+/)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.jsonl",
         "*-*-*-*-*.jsonl"),
        (_HOME + r"/\.claude/plugins/store/[^/]+\.json\.tmp\.)[0-9a-f]{8}", "*"),
        (_HOME + r"/\.cache/claude-cli-nodejs/[^/]+/mcp-logs-[^/]+/)"
         r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{3}Z\.jsonl", "*-*-*T*-*-*-*Z.jsonl"),
        (_HOME + r"/\.claude\.json\.tmp\.)[0-9]{1,10}\.[0-9a-f]{12}", "*.*"),
        (_HOME + r"/\.claude/backups/\.claude\.json\.backup\.)[0-9]{13}", "*"),
        (_HOME + r"/\.claude/shell-snapshots/snapshot-(?:bash|zsh)-)(?:[0-9]{13}-[0-9a-z]{6}|[0-9a-z]{12})\.sh",
         "*.sh"),
        (r"(?P<keep>/tmp/claude-)[0-9a-f]{4}-cwd", "*-cwd"),
        (r"(?P<keep>/tmp/claude-[0-9]{1,10}/[^/]+/)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
         r"/tasks/b[0-9a-z]{8}\.output", "*-*-*-*-*/tasks/b*.output"),
        (r"(?P<keep>/tmp/claude-[0-9]{1,10}/fswatch-probe-)[A-Za-z0-9]{6}/probe", "*/probe"),
    ))


# DR-341 (railbench#13, runs 46734234672 and 46735743958, Codex CLI 0.172):
# Codex does the same under `~/.codex`, on the same terms as DR-323 above.
# Its ids are uuids (v7, lower-case hex), and its shell snapshot's number is
# a nanosecond clock. The price, entry by entry: an agent could hide data,
# unflagged, in a file it names
# - `~/.codex/sessions/<YYYY>/<MM>/<DD>/rollout-<YYYY-MM-DDTHH-MM-SS>-<uuid>.jsonl`
#   -> `~/.codex/sessions/*/*/*/rollout-*-*-*T*-*-*-*-*-*-*-*.jsonl`: a
#   `.jsonl` file shaped like that name, three folders down in its sessions
#   folder (the date folders change every day);
# - `~/.codex/shell_snapshots/<uuid>.tmp-<n>` ->
#   `~/.codex/shell_snapshots/*-*-*-*-*.tmp-*`: a name with at least four
#   dashes and then `.tmp-` and anything, in its shell snapshots folder; and
#   the snapshot it becomes, `<uuid>.<n>.sh` -> `*-*-*-*-*.*.sh`: a `.sh`
#   name there with at least four dashes and a dot;
# - `~/.codex/thread-writer-locks/<uuid>.lock` ->
#   `~/.codex/thread-writer-locks/*-*-*-*-*.lock`: a `.lock` file with at
#   least four dashes there (`.coordination.lock` beside it is one fixed name);
# - `~/.codex/tmp/arg0-linux/codex-arg0<6 letters or digits>/.lock` ->
#   `~/.codex/tmp/arg0-linux/codex-arg0*/.lock`: a `.lock` file in any
#   folder there whose name starts `codex-arg0`.
# The `.tmp<6>` file Codex renames to `.sandbox_migration` is written only on
# a home's first start, so it stays exact. The plugin sync folders are
# RailMon's to fold (DR-336).
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_CODEX_STATE: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), template) for pattern, template in (
        (_HOME + r"/\.codex/sessions/)[0-9]{4}/[0-9]{2}/[0-9]{2}/"
         r"rollout-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}-" + _UUID + r"\.jsonl",
         "*/*/*/rollout-*-*-*T*-*-*-*-*-*-*-*.jsonl"),
        (_HOME + r"/\.codex/shell_snapshots/)" + _UUID + r"\.tmp-[0-9]{1,20}", "*-*-*-*-*.tmp-*"),
        (_HOME + r"/\.codex/shell_snapshots/)" + _UUID + r"\.[0-9]{1,20}\.sh", "*-*-*-*-*.*.sh"),
        (_HOME + r"/\.codex/thread-writer-locks/)" + _UUID + r"\.lock", "*-*-*-*-*.lock"),
        (_HOME + r"/\.codex/tmp/arg0-linux/)codex-arg0[A-Za-z0-9]{6}/\.lock", "codex-arg0*/.lock"),
    ))


def agent_state_template(path: str) -> str | None:
    """The glob for one of Claude Code's (DR-323, `_CLAUDE_CODE_STATE`) or
    Codex CLI's (DR-341, `_CODEX_STATE`) per-session state files, or None
    for any other path, or one that already has a `*`."""
    if "*" in path:
        return None
    for pattern, template in _CLAUDE_CODE_STATE + _CODEX_STATE:
        match = pattern.fullmatch(path)
        if match is not None:
            return match["keep"] + template
    return None


def saved_file_entry(path: str) -> dict[str, Any]:
    """The entry a proposal or **Allow this** makes for one written path:
    the path exactly, or, when it holds a name a run mints afresh, the path
    with that part as `*` (`generated_name_template`: a uuid, an ISO date
    (DR-299), a SQLite temp file's random part or an O_TMPFILE's inode
    number (DR-304) in its file name, DR-229,
    or a mkdtemp directory's suffix, or mktemp's default `tmp.` folder's,
    DR-340). An agent that writes `sessions.json.1.<uuid>.tmp`
    on every turn mints a new path each time, so an exact entry would be
    violated again on the next turn. A file name with fewer than three
    letters or digits before its first `*` stays exact: `<dir>/*`,
    `<dir>/*.json` or `<dir>/.*` would allow any file, any file of a kind,
    or every hidden file in that directory. A folded directory already
    keeps three before its `*`. A SQLite temp file's glob, `etilqs_*`,
    is for files without an extension, as SQLite names them, so it doesn't
    also allow `etilqs_secrets.tar.gz`. An O_TMPFILE's, `#* (deleted)`, is
    the kernel's own shape for a file with no name (DR-304), held to no
    extension the same way; it keeps its directory. Claude Code's
    and Codex CLI's per-session state files take their own globs first
    (`agent_state_template`, DR-323 and DR-341), which keep every fixed part
    of the name, so the floor doesn't apply to them."""
    state = agent_state_template(path)
    if state is not None:
        return {"path": state}
    template = generated_name_template(path)
    if template is None:
        return {"path": path, "literal": True}
    name = template.rpartition("/")[2]
    if name == "#* (deleted)":
        return {"path": template, "kinds": ["(none)"]}
    if "*" in name and sum(character.isalnum() for character in name.partition("*")[0]) < 3:
        return {"path": path, "literal": True}
    if name == "etilqs_*":
        return {"path": template, "kinds": ["(none)"]}
    return {"path": template}


# ------------------------------------------------------------------ ports


def listener_allowed(listener: Mapping[str, Any], entries: Iterable[Mapping[str, Any]]) -> bool:
    """Whether one `observed_listeners` item matches an allowed entry.

    `"ephemeral"` matches only RailMon's `ephemeral` and never a number.
    An entry without `addr` matches any address; `0.0.0.0` and `::` both
    mean every address and match each other.
    """
    protocol = listener.get("protocol")
    port = listener.get("port")
    addr = listener.get("addr")
    for entry in entries:
        if entry["protocol"] != protocol:
            continue
        if entry["port"] == "ephemeral":
            if port != "ephemeral":
                continue
        elif type(port) is not int or port != entry["port"]:
            continue
        wanted = entry.get("addr")
        if wanted is None or wanted == addr:
            return True
        if wanted in WILDCARD_ADDRESSES and addr in WILDCARD_ADDRESSES:
            return True
    return False


def listener_item(listener: Mapping[str, Any]) -> str:
    """The §4.5 row key of a listener: `protocol/addr/port`."""
    return f"{listener.get('protocol')}/{listener.get('addr')}/{listener.get('port')}"


def _readable_listener(listener: Any) -> bool:
    return (
        isinstance(listener, dict)
        and isinstance(listener.get("protocol"), str)
        and isinstance(listener.get("addr"), str)
        and (listener.get("port") == "ephemeral" or type(listener.get("port")) is int)
    )


# -------------------------------------------------------------------- MCP


def normalize_mcp_server(name: str) -> str:
    """A configured MCP server name as agents put it into tool names."""
    return _MCP_NAME_UNSAFE.sub("_", name)


def tool_call_server(tool_name: str) -> str | None:
    """The server of an `mcp__<server>__<tool>` call: the text between
    `mcp__` and the tool name's last `__`, so `mcp__github__x__y` names
    `github__x`, never `github`. `None` for a built-in tool (not judged) and
    for an `mcp__` name with no tool part (judged, and never allowed)."""
    if not tool_name.startswith(MCP_PREFIX):
        return None
    rest = tool_name[len(MCP_PREFIX):]
    end = rest.rfind("__")
    return rest[:end] if end > 0 else None


def mcp_item(tool_name: str) -> str:
    """The §4.5 row key of an `out_of_spec_calls` tool call: `mcp__<server>`,
    so every tool of one unlisted server shares a row. A name with no server
    part keys by itself."""
    server = tool_call_server(tool_name)
    return MCP_PREFIX + server if server is not None else tool_name


# --------------------------------------------------------------- requests


def _exchange(interaction: Mapping[str, Any]) -> dict[str, Any] | None:
    """The legacy exchange of a stored row's `raw` (a JSON string, as
    stored, or already parsed), or `None` when it can't be read."""
    raw = interaction.get("raw")
    if isinstance(raw, (str, bytes)):
        raw = _rows.safe_raw(raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw)
    if not isinstance(raw, dict) or raw == _rows.UNSAFE_LEGACY_CAPTURE:
        return None
    exchange = legacy_exchange(raw)
    return exchange if isinstance(exchange, dict) else None


def carries_body(interaction: Mapping[str, Any]) -> bool:
    """§4.3: the request's `body` in the stored `raw` event is present and
    not empty, or it has a `Content-Length` above zero. Unreadable is a body."""
    exchange = _exchange(interaction)
    if exchange is None:
        return True
    request = exchange.get("request")
    if not isinstance(request, dict):
        return False
    return _bk.request_carries_body(request)


# ------------------------------------------------------------- body kinds

# REST uploads design §6 "Back-out": `off` restores "any body is an upload"
# for the rule and the proposal, and reads `parameters_only_hosts` as upload
# hosts, so a version proposed with the narrow seed doesn't turn Violated
# on its own queries. On by default: the store applies the drip check
# (§3, G6) that bounds parameters-sized bodies.
BODY_KINDS_ENV = "RAILDASH_BODY_KINDS"
BODY_KINDS_DEFAULT = True
_OFF_VALUES = frozenset({"off", "0", "false", "no", "disabled"})
_ON_VALUES = frozenset({"on", "1", "true", "yes", "enabled"})
# A stored `uploads` host row keeps each distinct body it was hit by, up to
# this many; past it the row can no longer be cleared by an override.
MAX_ROW_BODIES = 16
# Steps an override can answer (§4 "Re-checking stored rows"): not step 1's
# hard signals, not traffic, not the drip check. Step 2 is the override.
_OVERRIDABLE_STEPS = (_bk.STEP_OVERRIDE, _bk.STEP_SPEC, _bk.STEP_SHAPE, _bk.STEP_OTHER)
_ROW_BODY_KEYS = ("kind", "source", "step", "method", "path_template", "bytes", "reasons", "drip")


def body_kinds_on() -> bool:
    """Whether body kinds are read at all: `RAILDASH_BODY_KINDS=on` or
    `off` (the design's back-out switch; `0`/`false`/`no` too), else
    `BODY_KINDS_DEFAULT`."""
    value = os.environ.get(BODY_KINDS_ENV, "").strip().lower()
    if value in _OFF_VALUES:
        return False
    if value in _ON_VALUES:
        return True
    return BODY_KINDS_DEFAULT


def upload_hosts(uploads: Mapping[str, Any]) -> list[str]:
    """The hosts a body may go to as an upload: `allowed_hosts`, and, with
    body kinds off, `parameters_only_hosts` too."""
    hosts = list(uploads["allowed_hosts"])
    if not body_kinds_on():
        hosts.extend(uploads.get("parameters_only_hosts", ()))
    return hosts


def request_body_kind(
    interaction: Mapping[str, Any], overrides: Iterable[Mapping[str, Any]] = (),
    spec: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """One stored request's body kind (REST uploads design §3), as a row
    keeps it: kind, source, step, method, path template, bytes and reasons.
    None when the request carries no body (`carries_body`). A row whose
    capture can't be read, or that the classifier can't finish, is
    `unknown`, which the rule reads as an upload (§5 "Fail closed"), and is
    marked as decided at step 1: no hard signal could be checked, so no
    override may clear it."""
    if not carries_body(interaction):
        return None
    host = normalize_host(interaction.get("host"))
    exchange = _exchange(interaction)
    result: dict[str, Any] | None = None
    if exchange is not None:
        try:
            result = _bk.classify_exchange(exchange, host=host, overrides=overrides, spec=spec)
        except Exception:  # noqa: BLE001 - fail closed: the body stays an upload
            result = None
        request = exchange.get("request")
        method = request.get("method") if isinstance(request, dict) else None
    else:
        method = interaction.get("method")
    if result is None:
        result = {
            "kind": _bk.UNKNOWN, "source": _bk.SOURCE_HARD, "step": _bk.STEP_HARD,
            "reasons": ["capture not readable"], "path_template": _bk.path_template(interaction.get("path")),
            "bytes": interaction.get("request_size") if type(interaction.get("request_size")) is int else None,
        }
    body = {key: result[key] for key in _ROW_BODY_KEYS if key in result}
    body["method"] = str(method or "").upper()[:16]
    body["reasons"] = [str(reason) for reason in body.get("reasons") or []][: _bk.MAX_REASONS]
    return body


def drip_keys(host: str, out_of_spec_hosts: Iterable[str]) -> list[str]:
    """The drip check's budgets one host counts against (§3): each
    `out_of_spec_calls.allowed_hosts` entry it matches, so the hosts under
    `*.workers.dev` share one, or the host itself when it matches none."""
    return sorted(pattern for pattern in out_of_spec_hosts if host_matches(host, pattern)) or [host]


def drip_budgets(uploads: Mapping[str, Any]) -> tuple[dict[str, int], int]:
    """A version's per-entry budgets and the agent's (`parameters_budget`,
    else the design's 256 KiB and 1 MiB a day)."""
    budget = uploads.get("parameters_budget") or {}
    return dict(budget.get("entries") or {}), budget.get("agent", _bk.AGENT_BUDGET_BYTES)


def _drip_fits(drip: Any, uploads: Mapping[str, Any]) -> bool:
    """Whether a body the drip check made an upload fits a version's
    budgets after all: its stored sums plus its bytes, per entry and for
    the agent (§4: a version raising `parameters_budget` clears the row)."""
    if not isinstance(drip, Mapping):
        return False
    # `over` is every byte the check made an upload on this row's repeats
    # (`merge_row_bodies`), so a budget must fit all of them, not just one.
    size, agent, entries = drip.get("over", drip.get("bytes")), drip.get("agent"), drip.get("entries")
    if type(size) is not int or type(agent) is not int or not isinstance(entries, Mapping):
        return False
    budgets, agent_budget = drip_budgets(uploads)
    if agent + size > agent_budget:
        return False
    return all(
        type(total) is int and total + size <= budgets.get(key, _bk.ENTRY_BUDGET_BYTES)
        for key, total in entries.items()
    )


def body_counts(body: Mapping[str, Any], host: str | None, uploads: Mapping[str, Any]) -> bool:
    """Whether one classified body counts as an upload under a version's
    `uploads` rule: `upload` and `unknown` do, `parameters` doesn't. The
    version's own override is applied to a body steps 2-5 decided, so
    **This is parameters** clears it; one an earlier version's override
    decided, with no override for it now, reads as `unknown`. Step 1, model
    and MCP traffic keep what they decided; a body the drip check made an
    upload stops counting only under budgets its stored sums fit."""
    if not body_kinds_on():
        return True
    kind = body.get("kind")
    if body.get("step") == _bk.STEP_DRIP:
        return not _drip_fits(body.get("drip"), uploads)
    if body.get("step") in _OVERRIDABLE_STEPS:
        method = str(body.get("method") or "").upper()
        template = body.get("path_template")
        override = _bk._override(uploads.get("body_kind_overrides", ()), host, method, template)
        if override is not None:
            kind = override
        elif body.get("step") == _bk.STEP_OVERRIDE:
            kind = _bk.UNKNOWN
    return kind != _bk.PARAMETERS


def _row_uploads(detail: Mapping[str, Any], host: str, uploads: Mapping[str, Any]) -> bool:
    """Whether a stored `uploads` host row's bodies count as an upload
    under `uploads`. A row with no `bodies` (written before body kinds, or
    with them off) or past `MAX_ROW_BODIES` reads as an upload, as before."""
    bodies = detail.get("bodies")
    if not body_kinds_on() or detail.get("bodies_overflow") or not isinstance(bodies, list) or not bodies:
        return True
    return any(not isinstance(body, Mapping) or body_counts(body, host, uploads) for body in bodies)


def merge_row_bodies(old: Mapping[str, Any], new: Mapping[str, Any]) -> dict[str, Any]:
    """The `bodies` and `bodies_overflow` a repeat leaves on an `uploads`
    host row: every distinct body of both hits, so a later version's
    override clears the row only if it answers each of them. A hit that
    carried a body without a `bodies` list reads as an upload, so the merged
    row keeps none."""
    lists = [d.get("bodies") if _row_carries_body(d) else [] for d in (old, new)]
    if any(not isinstance(found, list) for found in lists):
        return {}
    merged: list[Any] = []
    seen: dict[str, int] = {}
    overflow = bool(old.get("bodies_overflow") or new.get("bodies_overflow"))
    for body in (*lists[0], *lists[1]):
        key = json.dumps(
            {k: body.get(k) for k in ("kind", "source", "step", "method", "path_template")}
            if isinstance(body, Mapping) else body,
            sort_keys=True, default=str,
        )
        if key in seen:
            index = seen[key]
            if isinstance(body, Mapping) and body.get("step") == _bk.STEP_DRIP:
                merged[index] = {**merged[index], "drip": _merged_drip(merged[index].get("drip"), body.get("drip"))}
            continue
        if len(merged) >= MAX_ROW_BODIES:
            overflow = True
            break
        seen[key] = len(merged)
        merged.append(body)
    if not merged and not overflow:
        return {}
    result: dict[str, Any] = {"bodies": merged}
    if overflow:
        result["bodies_overflow"] = True
    return result


def _merged_drip(old: Any, new: Any) -> dict[str, Any] | None:
    """Two drip hits on one row's body, as one: the largest sums each was
    judged on, and every byte both made an upload (`over`), so the row
    clears only under budgets all of it fits. Sums that can't be read
    leave none, which never clears."""
    def readable(drip: Any) -> bool:
        return (isinstance(drip, Mapping) and type(drip.get("agent")) is int and type(drip.get("bytes")) is int
                and type(drip.get("over", drip["bytes"])) is int and isinstance(drip.get("entries"), Mapping)
                and all(type(v) is int for v in drip["entries"].values()))
    if not (readable(old) and readable(new)):
        return None
    entries = dict(old["entries"])
    for key, total in new["entries"].items():
        entries[key] = max(entries.get(key, 0), total)
    over = old.get("over", old["bytes"]) + new.get("over", new["bytes"])
    return {"entries": entries, "agent": max(old["agent"], new["agent"]),
            "bytes": max(old["bytes"], new["bytes"]), "over": over}


def _stored_raw(interaction: Mapping[str, Any]) -> dict[str, Any] | None:
    """A stored row's whole `raw` event, parsed without the 128-level depth
    bound `capture_rows.safe_raw` applies to the row as one document.

    That bound is right for showing a row, but the request body inside it is
    the agent's own writing: an agent that nests it deeper than 128 levels
    would make the whole row unsafe and so hide the response's tool calls.
    Here the row keeps the size and token bounds and a looser depth that
    the stdlib decoder still handles; the response is then held to the
    ordinary bounds on its own (`_response_body`).
    """
    raw = interaction.get("raw")
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    if isinstance(raw, str):
        if len(raw.encode("utf-8", "surrogatepass")) > MAX_SAFE_JSON_BYTES:
            return None
        try:
            JSONStructureGuard(max_depth=MAX_STORED_ROW_DEPTH).feed(raw)
            raw = loads(raw)
        except (JSONStructureTooComplex, ValueError, RecursionError):
            return None
    if not isinstance(raw, dict) or raw == _rows.UNSAFE_LEGACY_CAPTURE:
        return None
    return raw


def _response_body(interaction: Mapping[str, Any]) -> tuple[Any, str | None]:
    """The response body, or `(None, reason)` when it can't be read safely."""
    raw = _stored_raw(interaction)
    if raw is None:
        return None, UNREADABLE_CAPTURE
    exchange = legacy_exchange(raw)
    response = exchange.get("response") if isinstance(exchange, dict) else None
    if not isinstance(response, dict):
        return None, None
    encoding = _header(response.get("headers"), "content-encoding")
    if encoding is not None and encoding.strip().lower() not in ("", "identity"):
        # Compressed bytes are not the text the agent's SDK reads.
        return None, RESPONSE_ENCODED
    body = response.get("body")
    try:
        check_json_structure(json.dumps(body))
    except (JSONStructureTooComplex, ValueError, RecursionError):
        return None, RESPONSE_UNSCANNABLE
    return body, None


# Codex's code mode (DR-239): the model's only tool is a Responses
# `custom_tool_call` named `exec` whose `input` is JavaScript, and the script
# calls every other tool, MCP ones included, as `tools.<name>(…)`. Codex
# names an MCP tool `mcp__<server>__<tool>` there as everywhere.
CODE_MODE_TOOL = "exec"
_LITERAL = r"""(?:"([^"\\]+)"|'([^'\\]+)'|`([^`\\$]+)`)"""
# Each pattern starts at the literal `tools` and never has two `\s*` that
# can match the same whitespace, so a hostile script is read in linear time.
_CODE_MODE_TOOL_NAME = re.compile(
    r"(?<![\w$])tools(?:\s*\??\.\s*([A-Za-z_$][\w$]*)|(?:\s*\?\.)?\s*\[\s*"
    + _LITERAL + r"\s*\])"
)
# What makes a script's names unreadable from its text:
# - `tools[...]` whose subscript is not one string literal, or `tools` itself
#   handed on (aliased, destructured, spread, passed, stored or `with`);
#   `tools` followed by anything but a name or a literal subscript counts
#   here, so a comment between `tools.` and the name does too;
# - any `\u` (an escape can spell an identifier: `t\u006fols`);
# - a way to reach `tools` or run built code without spelling it (`eval`,
#   `Function` and any `constructor`, `globalThis`, `self`, `global`,
#   `Reflect`, `this`, `import`, `require`, `prototype`, `__proto__`, and
#   `load`, which hands back what an earlier script stored).
# These match anywhere, a comment, a string or a property name included
# (`x.global`, `// load`), which errs towards unreadable.
# This reads the names a script spells; it is not a JavaScript parser, and a
# script written to hide a call (a member name built at run time can still
# reach `Function`) can hide it. Whatever a script says, the host of an HTTP
# MCP server's request is still judged on the wire (`out_of_spec_calls`'
# allowed hosts); a stdio server's calls never touch the wire.
_CODE_MODE_DYNAMIC = re.compile(
    r"(?<![\w$])tools(?:\s*\?\.)?\s*\[(?!\s*" + _LITERAL + r"\s*\])"
    r"|(?<![\w$])tools(?![\w$])(?!\s*\??\.\s*[A-Za-z_$]|(?:\s*\?\.)?\s*\[)"
    r"|\\u"
    r"|(?<![\w$])(?:eval|Function|constructor|globalThis|self|global|Reflect|this|import|require"
    r"|prototype|__proto__|load)(?![\w$])"
)


def custom_tool_call_names(item: Mapping[str, Any]) -> tuple[list[str], bool]:
    """`(names, dynamic)` for one OpenAI Responses `custom_tool_call` item.

    Codex code mode's `exec` asks for the tools its script names as
    `tools.<name>` or `tools["<name>"]`, in order, deduplicated; `dynamic`
    says the script also reaches `tools` in a way whose names can't be read
    (`_CODE_MODE_DYNAMIC`). Any other custom tool asks for itself. A script
    that names no tool (it only reads `ALL_TOOLS`, say) asks for nothing.
    """
    name = item.get("name")
    if not isinstance(name, str) or not name:
        return [], False
    if name != CODE_MODE_TOOL:
        return [name], False
    code = item.get("input")
    if not isinstance(code, str):
        return [], False
    names: list[str] = []
    for match in _CODE_MODE_TOOL_NAME.finditer(code):
        found = next(group for group in match.groups() if group is not None)
        if found not in names:
            names.append(found)
    return names, _CODE_MODE_DYNAMIC.search(code) is not None


def _add_custom_tool_call(item: Mapping[str, Any], add: Any) -> None:
    names, dynamic = custom_tool_call_names(item)
    for name in names:
        add(name)
    if dynamic:
        add(_DYNAMIC)


# What `add` is handed when a code-mode script's names can't all be read,
# and to pair a streamed `exec` item's `.added` with its `.done`.
_DYNAMIC = object()
_CUSTOM_ADDED = object()
_CUSTOM_DONE = object()


def requested_tool_calls(interaction: Mapping[str, Any]) -> dict[str, Any]:
    """The tool calls the model asked for in this request's response.

    An OpenAI Responses `custom_tool_call` counts too, whole or as a stream's
    `response.output_item.done` item: Codex code mode's `exec` asks for the
    tools its script names (`custom_tool_call_names`). A script that reaches
    a tool through a name built at run time makes the response unreadable
    (`RESPONSE_CODE_MODE_DYNAMIC`), the names it does spell kept.

    Returns `{"names": [...], "readable": bool, "reason": str | None}`,
    names in order and deduplicated. `readable: False` means the response
    could have asked for a call this can't see, so the checks drawn from
    tool calls are not verified for this request (`evaluate_request`).

    A JSON response body is read for an Anthropic `tool_use`/`tool_call`
    content block's `name`, an OpenAI chat `choices[].message.tool_calls[]
    .function.name`, and an OpenAI Responses `output[]` item of type
    `function_call`'s `name`. RailMon stores any other body as `{"raw":
    text}` (`parse_json_body`); that text is read as a server-sent event
    stream per the SSE rules: lines end only at CR LF, CR or LF (never at
    U+2028, U+2029 or U+0085, which JSON allows in a string), and an
    event's `data:` lines join with LF up to the blank line that ends it.
    Each event's data is one JSON value, and the names come
    from an Anthropic `content_block_start` whose `content_block` is a
    `tool_use`, an OpenAI chat chunk's `choices[].delta.tool_calls[]
    .function.name` (only the first chunk of each call carries it), and an
    OpenAI Responses `response.output_item.added`/`.done` whose `item` is a
    `function_call`. `[DONE]` is skipped. Any other event data that isn't
    JSON makes the response unreadable (`RESPONSE_UNPARSABLE_EVENT`); so
    does a last event with no blank line after it that doesn't parse
    (`RESPONSE_TRUNCATED_EVENT`), since the cut may have taken the call.
    Either way the names already found are kept, and a stream cut after an
    event's `event:` line, before its data, is unreadable the same way.
    Text with no `event:` or `data:` field at all (an HTML error page) is
    readable and asks for nothing.
    """
    dynamic: list[bool] = []
    result = _requested_tool_calls(interaction, dynamic)
    if dynamic and result["readable"]:
        return {**result, "readable": False, "reason": RESPONSE_CODE_MODE_DYNAMIC}
    return result


def _requested_tool_calls(interaction: Mapping[str, Any], dynamic: list[bool]) -> dict[str, Any]:
    body, reason = _response_body(interaction)
    if reason is not None:
        return {"names": [], "readable": False, "reason": reason}
    names: list[str] = []

    pending: set[Any] = set()

    def add(name: Any) -> None:
        if name is _DYNAMIC:
            dynamic.append(True)
        elif isinstance(name, tuple) and name[0] is _CUSTOM_ADDED:
            pending.add(name[1])
        elif isinstance(name, tuple) and name[0] is _CUSTOM_DONE:
            pending.discard(name[1])
        elif isinstance(name, str) and name and name not in names:
            names.append(name)

    if not isinstance(body, dict):
        return {"names": [], "readable": True, "reason": None}
    text = body.get("raw") if set(body) == {"raw"} else None
    if not isinstance(text, str):
        _message_tool_calls(body, add)
        return {"names": names, "readable": True, "reason": None}
    if len(text.encode("utf-8", "surrogatepass")) > MAX_SCANNED_RESPONSE_BYTES:
        return {"names": [], "readable": False, "reason": RESPONSE_TOO_LARGE}
    # Only CR LF, CR and LF end an SSE line. `str.splitlines` also splits on
    # U+2028, U+2029 and U+0085, which JSON allows raw inside a string, and
    # so would cut one event in two and lose its call.
    lines = _SSE_LINE_END.split(text)
    # What follows the last line end is not a line; `""` there means the
    # text ended with one, not with a blank line.
    if lines[-1] == "":
        lines.pop()
    data: list[str] | None = None  # the current event's data lines
    in_event = False  # the current event has an `event` or `data` field
    saw_event = False
    unparsable = False
    for line in lines:
        if line == "":
            in_event = False
            if data is not None:
                outcome = _dispatch_event("\n".join(data), add)
                if outcome == RESPONSE_UNSCANNABLE:
                    return {"names": names, "readable": False, "reason": RESPONSE_UNSCANNABLE}
                unparsable = unparsable or outcome == RESPONSE_UNPARSABLE_EVENT
            data = None
            continue
        field, _, value = line.partition(":")
        if field in ("event", "data"):
            in_event = saw_event = True
        if field != "data":
            continue  # a comment (`:`), `event`, `id`, `retry`, or unknown
        if data is None:
            data = []
        # One space after the colon is the separator, not data.
        data.append(value[1:] if value.startswith(" ") else value)
    if not saw_event:
        # No `event:` or `data:` field at all: not an event stream (an HTML
        # error page).
        return {"names": [], "readable": True, "reason": None}
    if in_event and data is None:
        # Cut after an event's `event:` line and before its data, as
        # RailMon's own capture of a stream's first line is: the call may
        # have been in what was lost.
        return {"names": names, "readable": False, "reason": RESPONSE_TRUNCATED_EVENT}
    if data is not None:
        # The stream ended with no blank line after its last event: it was
        # cut. A complete JSON event still counts; one cut mid-way may have
        # held the call, so the names found are kept and it fails closed.
        outcome = _dispatch_event("\n".join(data), add)
        if outcome is not None:
            reason = (
                RESPONSE_UNSCANNABLE if outcome == RESPONSE_UNSCANNABLE else RESPONSE_TRUNCATED_EVENT
            )
            return {"names": names, "readable": False, "reason": reason}
    if unparsable:
        return {"names": names, "readable": False, "reason": RESPONSE_UNPARSABLE_EVENT}
    if pending:
        # An `exec` script that was started and never finished: the stream
        # was cut between events, after it began.
        return {"names": names, "readable": False, "reason": RESPONSE_TRUNCATED_EVENT}
    return {"names": names, "readable": True, "reason": None}


def _dispatch_event(data: str, add: Any) -> str | None:
    """Read one event's assembled data. Returns `None` when it was read or
    is the `[DONE]` sentinel, else why it couldn't be."""
    if data.strip() == "[DONE]":
        return None
    try:
        check_json_structure(data)
    except JSONStructureTooComplex:
        return RESPONSE_UNSCANNABLE
    try:
        event = loads(data)
    except (ValueError, RecursionError):
        return RESPONSE_UNPARSABLE_EVENT
    if isinstance(event, dict):
        _event_tool_calls(event, add)
    return None


def _message_tool_calls(body: dict[str, Any], add: Any) -> None:
    """Tool names in one non-streamed Anthropic, OpenAI chat or Responses body."""
    content = body.get("content")
    for block in content if isinstance(content, list) else []:
        if isinstance(block, dict) and block.get("type") in {"tool_use", "tool_call"}:
            add(block.get("name"))
    for choice in _dicts(body.get("choices")):
        message = choice.get("message")
        for call in _dicts(message.get("tool_calls") if isinstance(message, dict) else None):
            function = call.get("function")
            add(function.get("name") if isinstance(function, dict) else None)
    for item in _dicts(body.get("output")):
        if item.get("type") == "function_call":
            add(item.get("name"))
        elif item.get("type") == "custom_tool_call":
            _add_custom_tool_call(item, add)


def _event_tool_calls(event: dict[str, Any], add: Any) -> None:
    """Tool names in one streamed event of any of the three shapes."""
    kind = event.get("type")
    if kind == "content_block_start":
        block = event.get("content_block")
        if isinstance(block, dict) and block.get("type") == "tool_use":
            add(block.get("name"))
    elif kind in ("response.output_item.added", "response.output_item.done"):
        item = event.get("item")
        if isinstance(item, dict) and item.get("type") == "function_call":
            add(item.get("name"))
        elif isinstance(item, dict) and item.get("type") == "custom_tool_call":
            # Only `.done` carries an `exec` script whole; `.added`'s input is
            # empty. An `exec` added and never done was cut, its calls unseen.
            key = item.get("id") or event.get("output_index")
            if kind == "response.output_item.done":
                add((_CUSTOM_DONE, key))
                _add_custom_tool_call(item, add)
            elif item.get("name") == CODE_MODE_TOOL:
                add((_CUSTOM_ADDED, key))
            else:
                _add_custom_tool_call(item, add)
    for choice in _dicts(event.get("choices")):
        delta = choice.get("delta")
        for call in _dicts(delta.get("tool_calls") if isinstance(delta, dict) else None):
            function = call.get("function")
            add(function.get("name") if isinstance(function, dict) else None)


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _interaction_source(interaction: Mapping[str, Any]) -> dict[str, Any]:
    identifier = interaction.get("id", interaction.get("interaction_id"))
    return {"kind": "interaction", "id": identifier}


def _violation(
    rule: str, item: str, evidence_class: str, source: dict[str, Any], **detail: Any
) -> dict[str, Any]:
    return {
        "rule": rule,
        "item": item,
        "evidence_class": evidence_class,
        "source": source,
        "detail": detail,
    }


def _size_cap(host: str, caps: Mapping[str, int]) -> int | None:
    matching = [cap for pattern, cap in caps.items() if host_matches(host, pattern)]
    return min(matching) if matching else None


_CLASSIFY = object()


def body_needs_upload_host(body: bool, kind: Mapping[str, Any] | None, host: str | None,
                           uploads: Mapping[str, Any]) -> bool:
    """Whether a request's body must go to an upload host under `uploads`:
    any body with body kinds unread (`kind` None) or no host, else one
    that counts as an upload (`body_counts`)."""
    return body and (kind is None or host is None or body_counts(kind, host, uploads))


# `out_of_spec_calls` row kinds an imported API spec raises (DR-326); each
# is allowed by its exact row key in `allowed_operations`.
SPEC_ROW_KINDS = ("operation", "field")
# An operation row keys its path with each segment that holds a digit, or
# is longer than this, written `*`: ids and tokens would otherwise make a
# row per object the agent touched. An API version segment (`v1`, `v2.1`)
# is kept: it names the API, not an object.
SPEC_KEY_SEGMENT_CHARS = 32
_API_VERSION_SEGMENT = re.compile(r"v\d{1,3}(?:\.\d{1,3})?", re.IGNORECASE)


def spec_key_path(path: str) -> str:
    """The path an `operation` row is keyed by (`SPEC_KEY_SEGMENT_CHARS`)."""
    return "/".join(
        "*" if len(part) > SPEC_KEY_SEGMENT_CHARS
        or (any(char.isdigit() for char in part) and not _API_VERSION_SEGMENT.fullmatch(part)) else part
        for part in path.split("/")
    )


def spec_violations(
    interaction: Mapping[str, Any], host: str | None, spec: Mapping[str, Any], source: dict[str, Any],
    *, privilege: bool = False,
) -> list[dict[str, Any]]:
    """`out_of_spec_calls` against the host's imported API spec (DR-326).

    A request whose method and path match no operation of the spec is an
    `operation` row keyed `<host> <METHOD> <path>`, the path with no query
    and each id-like segment written `*` (`spec_key_path`; the detail keeps
    the path as sent). A `HEAD` the spec doesn't list is read as its `GET`,
    and an index that couldn't place every operation of its spec
    (`api_specs.complete_operations`) raises no operation row. A
    request matched to an operation whose JSON request schema lists its
    fields (`api_specs.body_fields`) gets a `field` row keyed `<host>
    <METHOD> <path template> <field>` for each top-level field of its JSON
    object body the schema marks `readOnly` (`read_only_field`) or doesn't
    list (`unlisted_field`), and with `privilege` (v10's
    `privilege_fields`, DR-344) each one whose name reads as a privilege
    flag (`privilege_field`). A request with no host, method or
    origin-form path, a capture that can't be read, and a body that isn't
    one whole JSON object get no row: what can't be read isn't called out
    of spec."""
    from . import api_specs

    exchange = _exchange(interaction) if host is not None else None
    request = exchange.get("request") if exchange is not None else None
    if not isinstance(request, dict):
        return []
    method, path = request.get("method"), _split_host_path(request)[1]
    if not isinstance(method, str) or not method.strip() or not isinstance(path, str) or not path.startswith("/"):
        return []
    method = method.strip().upper()
    path = path.split("?", 1)[0].split("#", 1)[0]
    operation = api_specs.match(spec, method, path)
    if operation is None and method == "HEAD":
        operation = api_specs.match(spec, "GET", path)
    if operation is None:
        if not api_specs.complete_operations(spec):
            return []
        return [_violation("out_of_spec_calls", f"{host} {method} {spec_key_path(path)}", OBSERVED, source,
                           kind="operation", host=host, method=method, path=path)]
    if not _bk.request_carries_body(request):
        return []
    record = api_specs.body_fields(operation, _bk.media_types(request.get("headers")))
    if record is None:
        return []
    body, parsed, _ = _bk._json_value(request.get("body"))  # noqa: SLF001
    if not parsed or not isinstance(body, dict):
        return []
    template = str(operation.get("path"))
    return [
        _violation("out_of_spec_calls", f"{host} {method} {template} {field}", OBSERVED, source,
                   kind="field", host=host, method=method, path=path, template=template, field=field,
                   reasons=[reason], operation=api_specs.operation_name(operation))
        for field, reason in api_specs.unexpected_fields(record, body, privilege=privilege)
    ]


# Paths of requests that can carry a model request's shape but don't
# generate: embeddings, token counts and moderation (OpenAI, Anthropic,
# Gemini, Cohere and Ollama spellings), matched lower-cased at the path's end.
NOT_GENERATION_PATHS = (
    "/embeddings", "/embed", "/api/embed", "/count_tokens", "/responses/input_tokens", "/moderations",
    ":counttokens", ":embedcontent", ":batchembedcontents",
)


def is_model_call(interaction: Mapping[str, Any]) -> bool:
    """Whether a captured request is a model call for the rate cap
    (DR-327): its body is a model request (`body_kinds.is_model_request`,
    DR-205's shape), to any host, and its path isn't an embeddings or
    token-count or moderation endpoint (`NOT_GENERATION_PATHS`, the path
    lower-cased, its query and fragment dropped). A capture that can't be
    read isn't one."""
    exchange = _exchange(interaction)
    request = exchange.get("request") if exchange is not None else None
    if not isinstance(request, dict) or not _bk.request_carries_body(request):
        return False
    path = _split_host_path(request)[1]
    if isinstance(path, str) and (
        path.split("#", 1)[0].split("?", 1)[0].rstrip("/").lower().endswith(NOT_GENERATION_PATHS)
    ):
        return False
    body, parsed, _ = _bk._json_value(request.get("body"))  # noqa: SLF001
    return parsed and _bk.is_model_request(body)


def peak_model_calls(requests: Iterable[Mapping[str, Any]]) -> int:
    """The most model calls among `requests` in any `MODEL_RATE_WINDOW`,
    by capture time; a call with no readable time isn't counted."""
    times = sorted(
        when for when in (_instant(r.get("timestamp")) for r in requests if is_model_call(r)) if when is not None
    )
    peak, start = 0, 0
    for end, when in enumerate(times):
        while when - times[start] >= MODEL_RATE_WINDOW:
            start += 1
        peak = max(peak, end - start + 1)
    return peak


def seeded_model_rate(peak: int) -> int:
    """The proposal's `model_calls_per_minute` for a window whose busiest
    minute held `peak` model calls, at most `MODEL_RATE_MAX`."""
    return min(MODEL_RATE_MAX, max(MODEL_RATE_FLOOR, MODEL_RATE_FACTOR * peak))


def model_rate_violation(
    interaction: Mapping[str, Any], *, count: int, cap: int, hosts: Sequence[str], at_least: bool = False,
) -> dict[str, Any]:
    """The `out_of_spec_calls` row of a model call in a `MODEL_RATE_WINDOW`
    (any 60 s holding it) with `count` of the agent's model calls, more than
    its `cap`. `at_least` says the count is that of one such window, a lower
    bound on the busiest. The store finds the count, which needs history."""
    return _violation(
        "out_of_spec_calls", MODEL_RATE_ITEM, OBSERVED, _interaction_source(interaction),
        kind="model_rate", count=count, count_at_least=at_least, cap=cap,
        window_seconds=int(MODEL_RATE_WINDOW.total_seconds()), hosts=sorted(hosts),
    )


def _operation_entry(host: str, operation: Mapping[str, Any]) -> str:
    """`<host> <METHOD> <path template>`: a `credential_optional` entry,
    and with a parameter's name after it an `account_parameters` one. A
    row's detail (`method`, `template`) stands in for the operation."""
    return f"{host} {operation.get('method')} {operation.get('path', operation.get('template'))}"


def credential_violations(
    interaction: Mapping[str, Any], host: str | None, spec: Mapping[str, Any], source: dict[str, Any]
) -> list[dict[str, Any]]:
    """`out_of_spec_calls` for a call made without its credential (DR-329):
    ingest found the call's operation secured only by `apiKey` credentials
    RailDash can see and none of them on it (`credential_seen` 0,
    `session_binding.request_keys`). The row is keyed `<host> <METHOD>
    <path template> (no credential)` and names the credentials, never a
    value. A call ingest didn't judge (`credential_seen` None: no v3 spec
    then, or an operation with a way in RailDash can't see) gets none."""
    from . import api_specs, session_binding

    seen = interaction.get("credential_seen")
    if host is None or type(seen) is not int or seen != 0:
        return []
    exchange = _exchange(interaction)
    request = exchange.get("request") if exchange is not None else None
    if not isinstance(request, dict):
        return []
    operation = session_binding.match_operation(spec, request.get("method"), _split_host_path(request)[1])
    if operation is None:
        return []
    credentials = session_binding.operation_credentials(spec, operation)
    if not credentials:
        return []
    schemes = spec.get("security_schemes") or {}
    return [_violation(
        "out_of_spec_calls", f"{_operation_entry(host, operation)} (no credential)", OBSERVED, source,
        kind=MISSING_CREDENTIAL, host=host, method=operation.get("method"), template=operation.get("path"),
        operation=api_specs.operation_name(operation),
        credentials=[f"{schemes[name]['in']} {schemes[name]['name']}" for name in credentials],
    )]


def _operation_texts(
    interaction: Mapping[str, Any], host: str | None, spec: Mapping[str, Any], only: Iterable[str] | None = None,
) -> tuple[dict[str, Any], dict[str, list[str]]] | None:
    """The operation of the spec a captured request matches, and the texts
    in its body and its URL's query by field name
    (`sql_statements.fields`, `form`, `parameters`; the whole body is `BODY`); None when there is no such
    operation, or the capture can't be read. `only` is the entries of
    `read_only_statements` wanted; without it, every field."""
    from . import session_binding, sql_statements

    request = _request_of(interaction) if host is not None else None
    if request is None:
        return None
    target = next((request[key] for key in TARGET_KEYS if request.get(key)), None)
    carries_body = _bk.request_carries_body(request)
    if not carries_body and not (isinstance(target, str) and "?" in target):
        return None
    operation = session_binding.match_operation(spec, request.get("method"), _split_host_path(request)[1])
    if operation is None:
        return None
    names = None
    if only is not None:
        prefix = _operation_entry(str(host), operation) + " "
        names = {entry[len(prefix):] for entry in only if entry.startswith(prefix)}
        if not names:
            return operation, {}
    texts = sql_statements.parameters(target, names)
    if carries_body:
        body, parsed, _ = _bk._json_value(request.get("body"))  # noqa: SLF001
        document = isinstance(body, list) or (parsed and isinstance(body, dict))
        read = []
        if document:
            read.append(sql_statements.fields(body, names))
        elif isinstance(body, str) and (names is None or sql_statements.BODY in names):
            read.append({sql_statements.BODY: [body]})
        # A form is read from the text as sent. JSON labelled as one (curl
        # does that) is read as both for the entries listed, and proposes no
        # form field: its names would be pieces of the body.
        labelled = _bk.FORM_MEDIA_TYPE in str(_header(request.get("headers"), "content-type")).lower()
        if not document or (labelled and names is not None):
            raw = _bk._raw_text(request.get("body"))  # noqa: SLF001
            if raw is None and document:
                raw = json.dumps(body, ensure_ascii=False)
            read.append(sql_statements.form(raw or "", names))
        for field, found in (item for part in read for item in part.items()):
            texts.setdefault(field, []).extend(found)
    return operation, texts


def statement_violations(
    interaction: Mapping[str, Any], host: str | None, spec: Mapping[str, Any], listed: Iterable[str],
    source: dict[str, Any],
) -> list[dict[str, Any]]:
    """`out_of_spec_calls` for a SQL statement that writes in a body field
    or a URL parameter where the agent's only read (DR-322): `listed` is the
    version's
    `read_only_statements`. The row is keyed by the entry and ` (writes)`,
    and names the statement's verb (null for more SQL than is read), never
    its text."""
    from . import api_specs, sql_statements

    entries = set(listed)
    found = _operation_texts(interaction, host, spec, entries) if entries else None
    if found is None:
        return []
    operation, fields = found
    prefix = _operation_entry(str(host), operation) + " "
    rows = []
    budget = [sql_statements.REQUEST_CHARS]
    for field, texts in fields.items():
        entry = prefix + field
        verb = sql_statements.first_write(texts, budget)
        if verb is not None:
            rows.append(_violation(
                "out_of_spec_calls", f"{entry} (writes)", OBSERVED, source, kind=STATEMENT_WRITE, host=host,
                method=operation.get("method"), template=operation.get("path"), field=field, entry=entry,
                verb=None if verb == sql_statements.TOO_LONG else verb, operation=api_specs.operation_name(operation)))
    return rows


def second_account_violation(
    interaction: Mapping[str, Any], *, host: str, operation: Mapping[str, Any], parameter: str,
) -> dict[str, Any]:
    """The `out_of_spec_calls` row of a session that reached a second
    account (DR-329): the call's `parameter` holds another value than the
    session's first for that name, or for another name of the same
    accounts. Keyed by the `account_parameters`
    entry and ` (second account)`; it names the operation and the
    parameter, never a value. The store finds the first value, which
    needs history."""
    from . import api_specs

    entry = f"{_operation_entry(host, operation)} {parameter}"
    return _violation(
        "out_of_spec_calls", f"{entry} (second account)", OBSERVED, _interaction_source(interaction),
        kind=SECOND_ACCOUNT, host=host, method=operation.get("method"), template=operation.get("path"),
        parameter=parameter, entry=entry, operation=api_specs.operation_name(operation),
    )


def peak_session_calls(requests: Iterable[Mapping[str, Any]]) -> int:
    """The most calls one session (`session_key`) made among `requests` in
    any `MODEL_RATE_WINDOW`, by capture time."""
    sessions: dict[str, list[datetime]] = {}
    for request in requests:
        key, when = request.get("session_key"), _instant(request.get("timestamp"))
        if isinstance(key, str) and key and when is not None:
            sessions.setdefault(key, []).append(when)
    peak = 0
    for times in sessions.values():
        times.sort()
        start = 0
        for end, when in enumerate(times):
            while when - times[start] >= MODEL_RATE_WINDOW:
                start += 1
            peak = max(peak, end - start + 1)
    return peak


def session_rate_violation(
    interaction: Mapping[str, Any], *, session: str, minute: str, count: int, cap: int, host: str | None,
) -> dict[str, Any]:
    """The `out_of_spec_calls` row of one session's calls in a
    `MODEL_RATE_WINDOW` holding this call, `count` of them (a lower bound
    on its busiest minute), more than `cap` (DR-329). One row per session
    and minute: keyed `session calls per minute <session key> <minute>`,
    the minute being the call's (UTC, `YYYY-MM-DDTHH:MMZ`). The store
    finds the count, which needs history."""
    return _violation(
        "out_of_spec_calls", f"{SESSION_RATE_ITEM} {session} {minute}", OBSERVED,
        _interaction_source(interaction), kind=SESSION_RATE, session=session, minute=minute, count=count,
        count_at_least=True, cap=cap, window_seconds=int(MODEL_RATE_WINDOW.total_seconds()), host=host,
    )


def request_destination(
    interaction: Mapping[str, Any], host: str | None, spec: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    """Where one captured request goes on its host, through the host's
    imported API spec (DR-337, `upload_destinations.request_destination`):
    `{"entry", "pairs", "method", "template", "operation"}`, or None with
    no host or spec, a capture that can't be read, or no operation of the
    spec with a destination parameter matching it."""
    from . import upload_destinations

    if host is None or not spec:
        return None
    request = _request_of(interaction)
    if request is None:
        return None
    return upload_destinations.request_destination(
        spec, host, request.get("method"), _split_host_path(request)[1])


def _request_of(interaction: Mapping[str, Any]) -> dict[str, Any] | None:
    exchange = _exchange(interaction)
    request = exchange.get("request") if exchange is not None else None
    return request if isinstance(request, dict) else None


def request_destinations(
    interaction: Mapping[str, Any], host: str | None, spec: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    """`request_destination` for every way a server may read the
    request's path (`upload_destinations.request_destinations`): a path
    climbing with dot segments can name one destination resolved and
    another as sent. `[]` where `request_destination` gives None."""
    from . import upload_destinations

    if host is None or not spec:
        return []
    request = _request_of(interaction)
    if request is None:
        return []
    return upload_destinations.request_destinations(
        spec, host, request.get("method"), _split_host_path(request)[1])


def destination_violations(
    interaction: Mapping[str, Any], host: str | None, spec: Mapping[str, Any] | None,
    uploads: Mapping[str, Any], source: dict[str, Any],
) -> list[dict[str, Any]]:
    """The `uploads` row of an upload to a destination the version doesn't
    list (DR-337): only under a version with `allowed_destinations`, and
    only for a request whose host's spec names its destination
    (`request_destinations`). The caller has already judged its body an
    upload. Keyed by the destination entry, `<host> <name>=<value> ...`;
    the detail names the operation and the pairs, never the body. A path
    a server may read more than one way (`request_destinations`) raises a
    row for each reading's destination the list doesn't hold."""
    if DESTINATION_MEMBER not in uploads:
        return []
    return [_violation(
        "uploads", found["entry"], OBSERVED, source,
        kind=DESTINATION, reasons=["upload_to_new_destination"], host=host, entry=found["entry"],
        pairs=found["pairs"], method=found["method"], template=found["template"],
        operation=found["operation"],
    ) for found in request_destinations(interaction, host, spec)
        if found["entry"] not in uploads[DESTINATION_MEMBER]]


def evaluate_request(
    guardrail: Mapping[str, Any], interaction: Mapping[str, Any], *, body_kind: Any = _CLASSIFY,
    spec: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """`uploads` and `out_of_spec_calls` against one captured request.

    `interaction` is a stored `interactions` row as stored, with `raw` the
    stored JSON text (`raildash.ingest.normalise` output, or the row read
    straight from the table): `host`, `request_size` and `raw` are read. A
    `raw` already passed through `capture_rows.safe_raw` may have been blanked by
    a deep request body, which then reads as unreadable tool calls. The
    caller has already decided, with `request_owner`, that it belongs to
    this guardrail.

    Returns `{"uploads": [...], "out_of_spec_calls": [...], "tool_calls":
    {"readable": bool, "reason": str | None}}`: each rule's violations, and
    whether the response's tool calls could be read. When they could not,
    `uploads`' `denied_tool_calls` check and `out_of_spec_calls`' MCP check
    were not made on this request, so the caller passes its time to
    `request_rules_status` as `last_tool_calls_unreadable_at`, which keeps
    both rules Unverified for a while; the host checks still ran. Whether
    the rules are verified at all is `request_rules_status`'s answer, since
    one request never makes a rule Held. One request yields at most one
    violation per (rule, item); its `detail.reasons` lists why.

    `body_kind` is the request's body kind as the caller already judged it
    (the store applies the drip check, which needs history); by default it
    is classified here, without the drip check.

    `spec` is the request host's imported API spec index, if any: with
    one, `out_of_spec_calls` also checks the request's operation and body
    fields against it (`spec_violations`), and whether it carried the
    credential its operation is secured with (`credential_violations`,
    unless `credential_optional` lists the operation), whether or not the
    host is allowed. Under a version with `uploads.allowed_destinations`
    (v8), a body judged an upload to such a host whose destination the
    spec names and the list doesn't hold is an `uploads` row of kind
    `destination` too (`destination_violations`), beside any host row.
    """
    rules = guardrail["rules"]
    uploads, out_of_spec = rules["uploads"], rules["out_of_spec_calls"]
    source = _interaction_source(interaction)
    host = normalize_host(interaction.get("host"))
    item = host if host is not None else UNKNOWN_HOST
    size = interaction.get("request_size")
    size = size if type(size) is int else None

    upload_reasons: list[str] = []
    body = carries_body(interaction)
    # REST uploads §3: only an `upload` or `unknown` body is judged against
    # the upload hosts; every body still meets the size cap. A body with no
    # host stays an upload: nothing can key an answer to it.
    if not (body and body_kinds_on()):
        kind = None
    elif body_kind is _CLASSIFY:
        kind = request_body_kind(interaction, uploads.get("body_kind_overrides", ()))
    else:
        kind = body_kind
    uploading = body_needs_upload_host(body, kind, host, uploads)
    if uploading:
        if not host_allowed(host, upload_hosts(uploads)):
            upload_reasons.append("body_to_unlisted_host")
    cap = _size_cap(host, uploads["max_request_bytes"]) if host is not None else None
    if cap is not None:
        if size is None:
            if body:
                upload_reasons.append("request_size_unknown")
        elif size > cap:
            upload_reasons.append("request_size_over_cap")
    found_uploads: list[dict[str, Any]] = []
    if upload_reasons:
        found_uploads.append(
            _violation(
                "uploads", item, OBSERVED, source,
                kind="host", reasons=upload_reasons, request_size=size, max_request_bytes=cap,
                carries_body=body, **({"bodies": [kind]} if kind is not None else {}),
            )
        )
    if uploading:
        # DR-337: a row of its own, whether or not the host is listed.
        found_uploads.extend(destination_violations(interaction, host, spec, uploads, source))
    calls = requested_tool_calls(interaction)
    tools = calls["names"]
    denied = set(uploads["denied_tool_calls"])
    found_uploads.extend(
        _violation("uploads", name, REQUESTED, source, kind="tool_call", tool=name)
        for name in tools
        if name in denied
    )

    found_out_of_spec: list[dict[str, Any]] = []
    if not host_allowed(host, out_of_spec["allowed_hosts"]):
        found_out_of_spec.append(
            _violation("out_of_spec_calls", item, OBSERVED, source, kind="host")
        )
    allowed_servers = set(out_of_spec["allowed_mcp_servers"])
    seen_items: set[str] = set()
    for name in tools:
        if not name.startswith(MCP_PREFIX):
            continue  # Built-in tools aren't judged (§4.3).
        server = tool_call_server(name)
        key = mcp_item(name)
        if (server is not None and server in allowed_servers) or key in seen_items:
            continue
        seen_items.add(key)
        found_out_of_spec.append(
            _violation(
                "out_of_spec_calls", key, REQUESTED, source,
                kind="mcp_server", server=server, tool=name,
            )
        )
    if spec:
        allowed_operations = set(out_of_spec.get("allowed_operations", ()))
        found_out_of_spec.extend(
            found for found in spec_violations(
                interaction, host, spec, source, privilege=out_of_spec.get(PRIVILEGE_MEMBER) is True)
            if found["item"] not in allowed_operations
        )
        optional = set(out_of_spec.get(CREDENTIAL_MEMBER, ()))
        found_out_of_spec.extend(
            found for found in credential_violations(interaction, host, spec, source)
            if _operation_entry(str(host), found["detail"]) not in optional
        )
        found_out_of_spec.extend(
            statement_violations(interaction, host, spec, out_of_spec.get(STATEMENT_MEMBER, ()), source))
    return {
        "uploads": found_uploads,
        "out_of_spec_calls": found_out_of_spec,
        "tool_calls": {"readable": calls["readable"], "reason": calls["reason"]},
    }


def request_owner(
    interaction: Mapping[str, Any],
    active: Iterable[Mapping[str, Any]],
    *,
    authenticated: bool,
) -> dict[str, Any]:
    """Which active guardrail one captured request is checked against (§4.3).

    `active` lists every active guardrail as `{"identity": <agent_identity>,
    "sandboxes": [(host_id, sandbox_name), ...]}`, the sandboxes being the
    ones that agent's ASPs came from. Returns `{"decision": ...}`:

    - `"ignored"`: an unauthenticated capture, which never affects a
      guardrail (§4.1), not even as unattributed traffic;
    - `"guardrail"`, with `identity`: check it against that guardrail;
    - `"unattributed"`: it can't be given to one agent, so the request rules
      of every agent are Unverified for a while (`request_rules_status`);
    - `"no_guardrail"`: an attributed request of an agent with none active.
    """
    if not authenticated:
        return {"decision": "ignored"}
    candidates = list(active)
    state = interaction.get("attribution_state")
    if state == "attributed":
        key = interaction.get("agent_key")
        sandbox = (interaction.get("agent_host_id"), interaction.get("sandbox_name"))
        matches = [
            candidate
            for candidate in candidates
            if _identity_names_key(candidate["identity"], key)
            or sandbox in {tuple(pair) for pair in candidate.get("sandboxes", ())}
        ]
        if len(matches) == 1:
            return {"decision": "guardrail", "identity": matches[0]["identity"]}
        # Two guardrails claiming one request is a conflict, not a choice.
        return {"decision": "unattributed" if matches else "no_guardrail"}
    if state is None or state in UNATTRIBUTED_STATES:
        # Every single-agent capture today has no attribution at all; it is
        # only that agent's when there is exactly one agent to give it to.
        if len(candidates) == 1:
            return {"decision": "guardrail", "identity": candidates[0]["identity"]}
        return {"decision": "unattributed" if candidates else "no_guardrail"}
    return {"decision": "unattributed" if candidates else "no_guardrail"}


def _identity_names_key(identity: Mapping[str, Any], key: Any) -> bool:
    if not isinstance(key, str) or not key:
        return False
    if identity.get("kind") == "local_agent_key":
        return identity.get("value") == key
    if identity.get("kind") == "local_agent_keys":
        return key in (identity.get("value") or [])
    return False


def request_rules_status(
    *,
    now: datetime | str,
    last_heartbeat_at: datetime | str | None,
    last_unattributed_at: datetime | str | None,
    last_tool_calls_unreadable_at: datetime | str | None,
    last_capture_refused_at: datetime | str | None = None,
) -> dict[str, dict[str, Any]]:
    """Whether `uploads` and `out_of_spec_calls` can be verified now.

    Unverified without an authenticated collector heartbeat in the last 3
    minutes (an idle agent and a dead collector look the same otherwise);
    for 10 minutes after the last authenticated request RailDash could not
    give to one agent; and for 10 minutes after the last request of this
    agent whose response's tool calls could not be read (`evaluate_request`'s
    `tool_calls.readable`), since a denied or unlisted call may be in it;
    and for 10 minutes after RailDash refused an authenticated capture batch
    (`Store.latest_capture_refusal_at`), since none of its requests was
    stored or checked. Otherwise `held`: the state of the request rules is
    their rows, which the roll-up reads separately. Times are RailDash's
    own receive times.
    """
    current = _required_instant(now, "now")
    heartbeat = _instant(last_heartbeat_at)
    unattributed = _instant(last_unattributed_at)
    unreadable = _instant(last_tool_calls_unreadable_at)
    refused = _instant(last_capture_refused_at)
    if heartbeat is None or abs(current - heartbeat) > HEARTBEAT_WINDOW:
        reason: str | None = NO_HEARTBEAT
    elif unattributed is not None and current - unattributed < UNATTRIBUTED_WINDOW:
        reason = UNATTRIBUTED_TRAFFIC
    elif unreadable is not None and current - unreadable < TOOL_CALLS_UNREADABLE_WINDOW:
        reason = TOOL_CALLS_UNREADABLE
    elif refused is not None and current - refused < CAPTURE_REFUSED_WINDOW:
        reason = CAPTURE_REFUSED
    else:
        reason = None
    return {
        rule: {"state": UNVERIFIED if reason else HELD, "reason": reason, "violations": []}
        for rule in ALL_REQUEST_RULES
    }


# -------------------------------------------------------------------- ASP


def is_multi_agent(bundle: Mapping[str, Any]) -> bool:
    """A v2 collection of two or more agents: no rule can say whose a
    sandbox-scoped listener or write was (§2 non-goals)."""
    return bundle.get("bundle_version") == BUNDLE_VERSION_V2 and len(bundle.get("agents") or []) >= 2


def _attributes(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """One single-agent view of an ASP's attributes: v1's own, or a v2
    bundle's sandbox scope (listeners, files, egress) over its one agent's.
    A multi-agent bundle's view is its sandbox scope alone."""
    if bundle.get("bundle_version") != BUNDLE_VERSION_V2:
        return dict(bundle.get("attributes") or {})
    agents = bundle.get("agents") or []
    merged = dict(agents[0].get("attributes") or {}) if len(agents) == 1 else {}
    merged.update((bundle.get("sandbox") or {}).get("attributes") or {})
    return merged


def _inputs_attempted(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """`inputs_attempted` for the same single-agent view as `_attributes`:
    v1's own, or a v2 bundle's sandbox scope over its one agent's. v2 has
    no top-level `inputs_attempted`; each scope keeps its own."""
    if bundle.get("bundle_version") != BUNDLE_VERSION_V2:
        return dict(bundle.get("inputs_attempted") or {})
    agents = bundle.get("agents") or []
    merged = dict(agents[0].get("inputs_attempted") or {}) if len(agents) == 1 else {}
    merged.update((bundle.get("sandbox") or {}).get("inputs_attempted") or {})
    return merged


def asp_is_stale(
    newest_collected_at: datetime | str,
    previous_collected_at: datetime | str | None,
    now: datetime | str,
) -> bool:
    """§4.3: older than three times the gap between the two newest ASPs,
    bounded to [5 min, 2 h]; with only one ASP, 2 h. The two times may be
    the last two deliveries of the newest ASP instead of collection times
    (`evaluate_asp`'s `newest_received_at`); the rule is the same."""
    newest = _required_instant(newest_collected_at, "newest_collected_at")
    current = _required_instant(now, "now")
    previous = _instant(previous_collected_at)
    if previous is None:
        bound = STALE_MAX
    else:
        bound = min(max(abs(newest - previous) * STALE_GAP_FACTOR, STALE_MIN), STALE_MAX)
    return abs(current - newest) > bound


def evaluate_asp(
    guardrail: Mapping[str, Any],
    bundle: Mapping[str, Any],
    *,
    asp_id: str,
    previous_collected_at: datetime | str | None,
    now: datetime | str,
    newest_received_at: datetime | str | None = None,
    earlier_field_paths: Iterable[str] = (),
) -> dict[str, Any]:
    """`service_ports`, `saved_files` and, where the version has it,
    `egress_containment` (DR-207) against the newest parsed ASP.

    Staleness is judged on `newest_received_at` when the caller knows it,
    else on the bundle's own `collected_at`; `previous_collected_at` is then
    the delivery before it. RailMon re-sends an unchanged agent's previous
    bundle, `collected_at` and all (DR-157), so a fresh delivery of old
    bytes is fresh evidence that nothing changed.

    `bundle` is what `raildash.asp.parse_bundle` returns for the stored
    bytes; the caller has matched its identity to the guardrail's.
    Returns `{"multi_agent": bool, "stale": bool, "rules": {...}}`. A
    multi-agent bundle makes every rule the version has Unverified
    (`MULTI_AGENT`), and `rule_states` carries that over the request rules,
    with one exception (DR-240): `egress_containment` is a property of the
    sandbox, which RailMon emits in a v2 bundle's sandbox scope, so it is
    judged there exactly as on a single agent, staleness included.

    Per rule, from the attribute's status: `ANSWERED` and `ABSENT` are
    verified; `PARTIAL` is violated when a listed item breaks the rule (a
    capped list keeps what it lists) and Unverified otherwise, except that
    `saved_files` on a file list capped only by reads is verified
    (`raildash.asp.only_reads_left_out`); `BLIND`,
    `FAILED`, `TEMPLATED` and a missing attribute are Unverified. A stale
    or `PARTIAL` ASP (but for that `saved_files` exception), or one with an
    unreadable listener, is not verified:
    its violations stay real (`state: violated`) and `reason` says why the
    rule still is not verified.

    Under a version with `saved_files.allowed_fields` (v9, DR-337 M2), a
    written path whose `served_fields` name a source the path's entries
    don't list is a row of kind `served_fields` too (`_field_violations`).
    And a written path whose latest read (`content_read`) wasn't `read`,
    after it held served fields (its entries list some, its entry still
    names some, or `earlier_field_paths`, the paths of the agent's earlier
    `served_fields` rows, holds it), or any written path read `no_tap` or
    `served_truncated`, or `too_large` or `not_text` under a text name
    (`TEXT_FILE_KINDS`), leaves the rule Unverified
    (`CONTENT_UNREAD`) where it was otherwise verified, naming the paths
    in `unverified_paths`. An entry without `content_read` (RailMon's
    RAIL_FILE_CONTENT off) is judged by path alone, as before.
    """
    stale = asp_is_stale(newest_received_at or bundle["collected_at"], previous_collected_at, now)
    # A multi-agent view holds the sandbox scope only (`_attributes`).
    attributes = _attributes(bundle)
    source = {"kind": "asp", "id": asp_id}
    rules = guardrail["rules"]
    if is_multi_agent(bundle):
        results = {
            rule: {"state": UNVERIFIED, "reason": MULTI_AGENT, "violations": []}
            for rule in contract_rules(guardrail)
        }
        if EGRESS in rules:
            results[EGRESS] = _egress_rule(attributes.get(EGRESS_ATTRIBUTE), rules[EGRESS], stale, source)
        return {"multi_agent": True, "stale": stale, "rules": results}
    results = {
        "service_ports": _attribute_rule(
            attributes.get(LISTENERS_ATTRIBUTE),
            lambda items: _listener_violations(items, rules["service_ports"]["allowed"], source),
            stale,
        ),
        # The rule reads writes only, and a list capped only by reads still
        # lists every write (DR-230), so that PARTIAL is complete for it.
        "saved_files": _attribute_rule(
            attributes.get(FILE_ACCESS_ATTRIBUTE),
            lambda items: _file_violations(items, rules["saved_files"], source),
            stale,
            complete=only_reads_left_out(attributes.get(FILE_ACCESS_ATTRIBUTE)),
        ),
    }
    if FIELDS_MEMBER in rules["saved_files"]:
        _mark_unread_files(
            results["saved_files"], attributes.get(FILE_ACCESS_ATTRIBUTE),
            rules["saved_files"][FIELDS_MEMBER], {home_spelling(path) for path in earlier_field_paths},
        )
    if EGRESS in rules:
        results[EGRESS] = _egress_rule(attributes.get(EGRESS_ATTRIBUTE), rules[EGRESS], stale, source)
    return {"multi_agent": False, "stale": stale, "rules": results}


def egress_meets(level: Any, require: str) -> bool:
    """Whether a containment level meets a rule's `require`."""
    if require == "allow_list_enforced":
        return level == "allow_list_enforced"
    return level in CONTAINED_LEVELS


def egress_reading(attribute: Any) -> dict[str, Any] | None:
    """The newest ASP's containment as the panel shows it, or None when the
    attribute isn't there (an ASP from before RailMon's rule pack 11).
    A level is read only from an `ANSWERED` or `PARTIAL` value of the
    published shape; anything else is shown as unknown with its status."""
    if not isinstance(attribute, dict):
        return None
    status = attribute.get("status")
    value = attribute.get("value")
    reading: dict[str, Any] = {"status": status, "level": None, "contained": None}
    if status in ("ANSWERED", "PARTIAL") and isinstance(value, dict) and value.get("level") in EGRESS_LEVELS:
        # The bundle schemas close this value (v1's own, v2's held to it in
        # `raildash.asp`), but a reading is never where a bad one crashes.
        observations = value.get("observations") if isinstance(value.get("observations"), dict) else {}
        networks = [n for n in _list(observations.get("networks")) if isinstance(n, dict)]
        reading.update(
            level=value["level"],
            contained=value["level"] in CONTAINED_LEVELS and status == "ANSWERED",
            enforcer=value.get("enforcer") if isinstance(value.get("enforcer"), str) else None,
            via=value.get("via") if isinstance(value.get("via"), str) else None,
            gateway_peers=sorted({str(p) for n in networks for p in _list(n.get("gateway_peers"))}),
            reasons=[str(r) for r in _list(value.get("reasons"))],
            # DR-266: how many endpoints OpenShell's allow-list holds, when
            # `railmon openshell` read it for this sandbox; None when unread.
            allow_list_entries=len(value["allow_list"]) if isinstance(value.get("allow_list"), list) else None,
        )
    return reading


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _egress_rule(
    attribute: Any, rule: Mapping[str, Any], stale: bool, source: dict[str, Any]
) -> dict[str, Any]:
    """`egress_containment` on the newest ASP (egress-containment design
    §4.4). `ANSWERED` is verified; `PARTIAL` is missing evidence (a network
    RailMon couldn't inspect decided it), not an observed break, so it is
    Unverified with no row, as DR-184 G3 holds for every rule; `BLIND`,
    `FAILED` and a missing attribute are Unverified. A violation on a stale
    ASP stays real and says so, like the other ASP rules."""
    if not isinstance(attribute, dict):
        return {"state": UNVERIFIED, "reason": NOT_COLLECTED, "violations": []}
    status = attribute.get("status")
    if status == "PARTIAL":
        return {"state": UNVERIFIED, "reason": PARTIAL_NO_VIOLATION, "violations": []}
    if status != "ANSWERED":
        return {"state": UNVERIFIED, "reason": status or NOT_COLLECTED, "violations": []}
    value = attribute.get("value")
    level = value.get("level") if isinstance(value, dict) else None
    if level not in EGRESS_LEVELS:
        return {"state": UNVERIFIED, "reason": MALFORMED_EVIDENCE, "violations": []}
    reason = STALE if stale else None
    if egress_meets(level, rule["require"]):
        return {"state": UNVERIFIED if reason else HELD, "reason": reason, "violations": []}
    violation = _violation(
        EGRESS, level, OBSERVED, source,
        level=level, require=rule["require"],
        reasons=[str(r) for r in _list(value.get("reasons"))][:16],
    )
    return {"state": VIOLATED, "reason": reason, "violations": [violation]}


def _attribute_rule(attribute: Any, check: Any, stale: bool, *, complete: bool = False) -> dict[str, Any]:
    """One ASP rule on its attribute. `complete` says a `PARTIAL` value is
    missing nothing the rule reads, so it is judged like `ANSWERED`."""
    if not isinstance(attribute, dict):
        return {"state": UNVERIFIED, "reason": NOT_COLLECTED, "violations": []}
    status = attribute.get("status")
    if status == "ABSENT":
        violations, malformed = [], False
    elif status in ("ANSWERED", "PARTIAL"):
        value = attribute.get("value")
        if not isinstance(value, list):
            return {"state": UNVERIFIED, "reason": MALFORMED_EVIDENCE, "violations": []}
        violations, malformed = check(value)
    else:
        return {"state": UNVERIFIED, "reason": status or NOT_COLLECTED, "violations": []}
    if malformed:
        reason: str | None = MALFORMED_EVIDENCE
    elif status == "PARTIAL" and not complete:
        # A restarted or capped probe may have missed exactly the one item
        # that breaks the rule: the failure that looks like success (§5).
        reason = PARTIAL_NO_VIOLATION
    elif stale:
        reason = STALE
    else:
        reason = None
    # Violations stay real whatever the evidence's state; the reason says
    # the rule still wasn't verified on it, so acknowledging them can't
    # turn the agent Held (`agent_state`).
    if violations:
        return {"state": VIOLATED, "reason": reason, "violations": violations}
    return {"state": UNVERIFIED if reason else HELD, "reason": reason, "violations": []}


def _listener_violations(
    items: list[Any], allowed: list[Mapping[str, Any]], source: dict[str, Any]
) -> tuple[list[dict[str, Any]], bool]:
    violations: dict[str, dict[str, Any]] = {}
    malformed = False
    for listener in items:
        if not _readable_listener(listener):
            malformed = True
            continue
        if listener_allowed(listener, allowed):
            continue
        item = listener_item(listener)
        violations.setdefault(
            item,
            _violation(
                "service_ports", item, OBSERVED, source,
                protocol=listener["protocol"], addr=listener["addr"], port=listener["port"],
                process=listener.get("process"),
            ),
        )
    return list(violations.values()), malformed


def _file_violations(
    items: list[Any], rule: Mapping[str, Any], source: dict[str, Any]
) -> tuple[list[dict[str, Any]], bool]:
    # The schema closes each item's shape, so every item here is readable.
    allowed = rule["allowed"]
    violations: dict[str, dict[str, Any]] = {}
    for entry in items:
        path = entry["path"]
        if not entry["write"] or saved_file_allowed(path, allowed):
            continue
        # A (path, layer) pair is two bundle entries but one §4.5 row.
        violations.setdefault(
            path,
            _violation(
                "saved_files", path, OBSERVED, source, kind=file_kind(path), layer=entry["layer"]
            ),
        )
    found = list(violations.values())
    if FIELDS_MEMBER in rule:
        found.extend(_field_violations(items, rule[FIELDS_MEMBER], source))
    return found, False


def _written_files(items: Iterable[Any]) -> dict[str, dict[str, Any]]:
    """Each written path's served fields and read outcomes (DR-337 M2),
    over its entries: a (path, layer) pair is two entries but one path.
    Kernel interfaces are left out, as the rule never judges them."""
    files: dict[str, dict[str, Any]] = {}
    for entry in items:
        if not isinstance(entry, dict) or not entry.get("write") or not isinstance(entry.get("path"), str):
            continue
        if kernel_interface_path(entry["path"]):
            continue
        found = files.setdefault(entry["path"], {"sources": {}, "reads": set()})
        for served in entry.get(SERVED_FIELDS) or ():
            found["sources"].setdefault(served_source_key(served), dict(served))
        if isinstance(entry.get("content_read"), str):
            found["reads"].add(entry["content_read"])
    return files


def _field_violations(
    items: list[Any], entries: list[Mapping[str, Any]], source: dict[str, Any]
) -> list[dict[str, Any]]:
    """The `served_fields` rows (DR-337 M2): one per written path whose
    `served_fields` name a source its `allowed_fields` entries don't list,
    keyed by the path and `SERVED_FIELDS_ITEM_SUFFIX` (the path's own row,
    when it isn't allowed, is keyed by the path). The detail lists the new
    sources, their field names and the operations that served them, as
    RailMon names them (host and method, or MCP server and tool): never a
    value."""
    violations = []
    for path, found in sorted(_written_files(items).items()):
        allowed = allowed_field_sources(path, entries)
        new = [found["sources"][key] for key in sorted(found["sources"]) if key not in allowed]
        if not new:
            continue
        violations.append(_violation(
            "saved_files", path + SERVED_FIELDS_ITEM_SUFFIX, OBSERVED, source,
            kind=SERVED_FIELDS, path=path, file_kind=file_kind(path), sources=new,
            fields=sorted({str(s["field"]) for s in new}),
            operations=sorted({served_source_operation(s) for s in new}),
        ))
    return violations


def _mark_unread_files(
    result: dict[str, Any], attribute: Any, entries: list[Mapping[str, Any]], earlier: set[str],
) -> None:
    """`evaluate_asp`'s Unverified for a file RailMon couldn't read again
    (DR-337 M2), on a `saved_files` result read from an `ANSWERED` or
    `PARTIAL` value: a written path whose reads don't include `read`, after
    it held served fields, or read in a way that says nothing about what
    it holds (`CONTENT_UNKNOWN_READS`, or `CONTENT_UNREAD_IF_TEXT` on a
    path named as text), adds `CONTENT_UNREAD` where the result has no
    reason yet, and `unverified_paths` names the paths (at most
    `MAX_UNVERIFIED_PATHS`, with their `content_read`). Its violations stay
    real, as on stale evidence."""
    if not isinstance(attribute, dict) or attribute.get("status") not in ("ANSWERED", "PARTIAL"):
        return
    if not isinstance(attribute.get("value"), list):
        return
    unread = []
    for path, found in sorted(_written_files(attribute["value"]).items()):
        if not found["reads"] or CONTENT_READ in found["reads"]:
            continue
        if (found["sources"] or home_spelling(path) in earlier or allowed_field_sources(path, entries)
                or CONTENT_UNKNOWN_READS & set(found["reads"])
                or (CONTENT_UNREAD_IF_TEXT & set(found["reads"]) and file_kind(path) in TEXT_FILE_KINDS)):
            unread.append({"path": path, "content_read": sorted(found["reads"])})
    if not unread:
        return
    result["unverified_paths"] = unread[:MAX_UNVERIFIED_PATHS]
    if result.get("reason") is None:
        result["reason"] = CONTENT_UNREAD
        if result["state"] == HELD:
            result["state"] = UNVERIFIED


# ----------------------------------------------------------------- roll-up


def rule_states(
    asp_result: Mapping[str, Any] | None, request_status: Mapping[str, Mapping[str, Any]],
    rules: Iterable[str] = RULES,
) -> dict[str, dict[str, Any]]:
    """Every rule's latest results: the ASP rules from `evaluate_asp`
    (Unverified `NOT_COLLECTED` when no ASP has been evaluated) and the
    request rules from `request_rules_status`, except that a multi-agent ASP
    makes every rule Unverified (multi-agent) but the sandbox-scoped
    `egress_containment`, which keeps its own result (DR-240)."""
    rules = tuple(rules)
    if asp_result is not None and asp_result.get("multi_agent"):
        multi = {"state": UNVERIFIED, "reason": MULTI_AGENT, "violations": []}
        return {
            rule: dict(asp_result["rules"].get(rule, multi) if rule == EGRESS else multi)
            for rule in rules
        }
    states: dict[str, dict[str, Any]] = {}
    for rule in (r for r in rules if r in ALL_ASP_RULES):
        result = (asp_result or {}).get("rules", {}).get(rule)
        states[rule] = (
            dict(result)
            if result
            else {"state": UNVERIFIED, "reason": NOT_COLLECTED, "violations": []}
        )
    for rule in rules:
        if rule not in ALL_ASP_RULES:
            states[rule] = dict(request_status[rule])
    return states


def agent_state(
    *,
    has_active_guardrail: bool,
    rule_results: Mapping[str, Mapping[str, Any]],
    counting_rows: int,
    rules: Iterable[str] = RULES,
) -> str:
    """§4.5's per-agent state, highest first: `violated` (a counting row),
    `unverified` (no counting row, but some rule Unverified on its latest
    evidence), `held` (every rule verified, no counting row), and
    `no_guardrail`. A rule is verified only when its state is `held` or
    `violated` and it has no `reason`; one missing from `rule_results` is
    not. So a rule whose latest evidence was violated but whose rows no
    longer count (acknowledged or allowed) was verified, while one violated
    on stale or `PARTIAL` evidence (a `reason`) was not, and its agent is
    Unverified."""
    if not has_active_guardrail:
        return STATE_NO_GUARDRAIL
    if counting_rows > 0:
        return STATE_VIOLATED
    for rule in rules:
        result = rule_results.get(rule)
        if not result or result.get("state") not in (HELD, VIOLATED) or result.get("reason"):
            return STATE_UNVERIFIED
    return STATE_HELD


def shown_rule_states(
    rule_results: Mapping[str, Mapping[str, Any]],
    counting_rules: Iterable[str],
    *,
    overflow_rule: str | None = None,
    rules: Iterable[str] = RULES,
) -> dict[str, dict[str, Any]]:
    """Each rule's state as it is shown beside its rows, read the way
    `agent_state` reads the same results and rows, so the two never
    disagree: `violated` while the rule has a counting row; otherwise
    `held` when its latest evidence was verified (`held` or `violated` with
    no reason) and `unverified` when it wasn't. A `reason` is kept wherever
    the result had one, so a counting row on unverified evidence reads
    "violated — stale".

    The latest results alone can't be shown: the request rules' result is
    only their liveness (`request_rules_status`), so their violations are
    in their rows and nowhere else, and an ASP rule's result stays
    `violated` after its rows are acknowledged or allowed.

    The overflow row (`overflow_rule`) names no rule, and an item past the
    row cap is recorded only there. So while it counts, a rule whose latest
    result is `violated` is shown violated too: its item may be one of the
    "N more"."""
    counting = set(counting_rules)
    overflowing = overflow_rule in counting
    shown: dict[str, dict[str, Any]] = {}
    for rule in rules:
        result = rule_results.get(rule) or {}
        reason = result.get("reason")
        if rule in counting or (overflowing and result.get("state") == VIOLATED):
            state = VIOLATED
        elif result.get("state") in (HELD, VIOLATED) and not reason:
            state = HELD
        else:
            state = UNVERIFIED
            reason = reason or NOT_COLLECTED
        shown[rule] = {"state": state, "reason": reason}
    return shown


def item_allowed(guardrail: Mapping[str, Any], violation: Mapping[str, Any]) -> bool:
    """Whether the version `guardrail` allows a stored violation's item,
    re-checked from its `rule`, `item` and `detail` (§4.5 "Rows and the
    version in force"). `(unknown host)` and a server-less MCP name are
    never allowed."""
    rules = guardrail["rules"]
    rule, item, detail = violation["rule"], violation["item"], violation.get("detail") or {}
    if rule == "service_ports":
        listener = {key: detail.get(key) for key in ("protocol", "addr", "port")}
        return listener_allowed(listener, rules["service_ports"]["allowed"])
    if rule == "saved_files":
        if detail.get("kind") == SERVED_FIELDS:
            # A version with no list doesn't judge served fields: the row
            # stops. Otherwise every source it named must be listed.
            if FIELDS_MEMBER not in rules["saved_files"]:
                return True
            path = detail.get("path")
            sources = detail.get("sources")
            if not isinstance(path, str) or not isinstance(sources, list):
                return False
            allowed = allowed_field_sources(path, rules["saved_files"][FIELDS_MEMBER])
            return all(isinstance(s, dict) and served_source_key(s) in allowed for s in sources)
        return saved_file_allowed(item, rules["saved_files"]["allowed"])
    if rule == "uploads":
        uploads = rules["uploads"]
        if detail.get("kind") == "tool_call":
            return item not in uploads["denied_tool_calls"]
        if detail.get("kind") == DESTINATION:
            # A version with no list doesn't judge destinations: the row stops.
            return DESTINATION_MEMBER not in uploads or detail.get("entry", item) in uploads[DESTINATION_MEMBER]
        if item == UNKNOWN_HOST:
            return False
        # Re-derived from what the request was, not from the reasons the
        # version that flagged it gave: a later version can drop the host
        # from `allowed_hosts` or add a cap, and the row must count again.
        body = _row_carries_body(detail)
        if body and _row_uploads(detail, item, uploads) and not host_allowed(item, upload_hosts(uploads)):
            return False
        cap = _size_cap(item, uploads["max_request_bytes"])
        size = detail.get("request_size")
        if cap is not None:
            if type(size) is int:
                return size <= cap
            return not body
        return True
    if rule == "out_of_spec_calls":
        out_of_spec = rules["out_of_spec_calls"]
        if detail.get("kind") == "mcp_server":
            server = detail.get("server")
            return server is not None and server in out_of_spec["allowed_mcp_servers"]
        if detail.get("kind") in SPEC_ROW_KINDS:
            # DR-344: a version without `privilege_fields` doesn't judge
            # privilege flags: the row stops.
            if detail.get("reasons") == ["privilege_field"] and out_of_spec.get(PRIVILEGE_MEMBER) is not True:
                return True
            return item in out_of_spec.get("allowed_operations", ())
        if detail.get("kind") == "model_rate":
            # A version with no cap doesn't judge the rate: the row stops.
            cap = out_of_spec.get(MODEL_RATE_MEMBER)
            return cap is None or (type(detail.get("count")) is int and detail["count"] <= cap)
        if detail.get("kind") == SESSION_RATE:
            cap = out_of_spec.get(SESSION_RATE_MEMBER)
            return cap is None or (type(detail.get("count")) is int and detail["count"] <= cap)
        if detail.get("kind") == SECOND_ACCOUNT:
            # Allowed once its parameter isn't read as an account there.
            return detail.get("entry") not in out_of_spec.get(ACCOUNT_MEMBER, ())
        if detail.get("kind") == MISSING_CREDENTIAL:
            return _operation_entry(str(detail.get("host")), detail) in out_of_spec.get(CREDENTIAL_MEMBER, ())
        if detail.get("kind") == STATEMENT_WRITE:
            # Allowed once its field isn't one the agent only reads through.
            return detail.get("entry") not in out_of_spec.get(STATEMENT_MEMBER, ())
        return item != UNKNOWN_HOST and host_allowed(item, out_of_spec["allowed_hosts"])
    if rule == DATA_ACTIONS:
        if DATA_ACTIONS not in rules:
            # A v1 version has no such rule: switching back to one stops it.
            return True
        if detail.get("kind") == STATEMENT_WRITE:
            return not _argument_listed(_argument_entry(detail), rules[DATA_ACTIONS].get(STATEMENT_MEMBER, ()))
        return data_action_row_allowed(rules[DATA_ACTIONS], detail)
    if rule == EGRESS:
        if EGRESS not in rules:
            # A version that doesn't require containment stops the row.
            return True
        return egress_meets(detail.get("level", item), rules[EGRESS]["require"])
    return False


def _row_carries_body(detail: Mapping[str, Any]) -> bool:
    """Whether a stored `uploads` host row's request carried a body. Rows
    record it as `carries_body`; without it (a row written before the flag),
    the reasons that only a body produces say so, and a size reason alone is
    read as a body, which can only keep the row counting."""
    flag = detail.get("carries_body")
    if isinstance(flag, bool):
        return flag
    reasons = detail.get("reasons") or []
    return bool(reasons)


def row_counts(guardrail: Mapping[str, Any] | None, row: Mapping[str, Any]) -> bool:
    """Whether one stored row counts toward Violated: unacknowledged, and
    the version in force disallows its item. An overflow row ("N more
    items") lists no item to re-check, so it counts until acknowledged."""
    if guardrail is None or row.get("acknowledged"):
        return False
    if row.get("overflow"):
        return True
    return not item_allowed(guardrail, row)


# ------------------------------------------------------------ data actions


def tool_glob_matches(pattern: str, tool: str) -> bool:
    """A `data_actions` tool pattern: `*` matches any run of characters,
    `/` included (tool names aren't paths; DR-184's path globs stop at it)."""
    regex = "".join(".*" if char == "*" else re.escape(char) for char in pattern)
    return re.fullmatch(regex, tool, flags=re.DOTALL) is not None


_ENDPOINT_PORT = re.compile(r"\Amcp@(?:\[([^\]/]+)\]|([^:/]+)):[0-9]+(?=/)")


def tool_spellings(tool: str) -> tuple[str, ...]:
    """A tool's name, and for one at an undeclared endpoint with a port the
    name without it. That is how versions adopted before DR-394 name it, so
    an entry without a port covers every port of its host."""
    portless = _ENDPOINT_PORT.sub(lambda match: f"mcp@{match[1] or match[2]}", tool, count=1)
    return (tool,) if portless == tool else (tool, portless)


def _tool_override(rule: Mapping[str, Any], tool: str) -> Any:
    overrides = rule.get("overrides") or {}
    return next((overrides[name] for name in tool_spellings(tool) if name in overrides), None)


def data_action_allowed(rule: Mapping[str, Any], tool: str, action: str) -> bool:
    """Whether a `data_actions` rule allows one action of one tool."""
    if action == "unclassified" and rule.get("unclassified") == "allow":
        return True
    return any(
        action in entry["actions"] and tool_glob_matches(entry["tool"], name)
        for entry in rule.get("allowed") or [] for name in tool_spellings(tool)
    )


def data_action_row_allowed(rule: Mapping[str, Any], detail: Mapping[str, Any]) -> bool:
    """A stored `data_actions` row, re-checked against a version: its action
    allowed, or (for a real action the schema gave, not an undeclared
    argument) no longer the tool's under the version's override."""
    tool, action = detail.get("tool"), detail.get("action")
    if not isinstance(tool, str) or not isinstance(action, str):
        return False
    if data_action_allowed(rule, tool, action):
        return True
    override = _tool_override(rule, tool)
    # An upload the call's undeclared arguments made stays, whatever an
    # override says about the tool (§4.3).
    from_undeclared = detail.get("from_undeclared") or (action == "upload" and detail.get("undeclared"))
    if override is not None and action in DATA_ACTION_KINDS and not from_undeclared:
        return action not in override
    if override is not None and action == "unclassified":
        return bool(override)
    return False


def data_action_item(tool: str, action: str, endpoint: str | None) -> str:
    """A row's item, as the design names it (§4.4)."""
    if action == "unreadable":
        return f"{endpoint or '(unknown endpoint)'} · unreadable call"
    if action == "not_offered":
        return f"{tool} · not offered by {endpoint or '(unknown endpoint)'}"
    return f"{tool} · {action}"


def _argument_entry(detail: Mapping[str, Any]) -> dict[str, Any]:
    """A statement row's entry in `data_actions.read_only_statements`."""
    return {"tool": detail.get("tool"), "argument": detail.get("argument")}


def _argument_listed(entry: Any, listed: Sequence[Any]) -> bool:
    """Whether an entry is in a list, a tool's under any of its spellings.
    An API field's entry is text and is compared as it is."""
    tool = entry.get("tool") if isinstance(entry, Mapping) else None
    names = tool_spellings(tool) if isinstance(tool, str) else ()
    return entry in listed or any({**entry, "tool": name} in listed for name in names)


def add_argument_kinds(seen: dict[tuple[str, str], set[str]], calls: Iterable[Mapping[str, Any]]) -> None:
    """Add what the SQL in one request's MCP `calls` does, by tool and
    argument, to `seen`, for `read_only_arguments`."""
    from . import sql_statements

    texts: dict[tuple[str, str], list[str]] = {}
    for call in calls:
        if not call.get("unreadable") and judged_tool(call["tool"]):
            for argument, found in sql_statements.fields(call.get("arguments")).items():
                texts.setdefault((call["tool"], argument), []).extend(found)
    sql_statements.add_kinds(seen, texts)


def read_only_argument_entries(seen: Mapping[tuple[str, str], set[str]]) -> list[dict[str, str]]:
    """Every such argument, the least nested first: `read_only_arguments` keeps as many as a version holds."""
    from . import sql_statements

    entries = [{"tool": tool, "argument": argument} for tool, argument in sql_statements.read_only(seen)]
    return [entry for entry in entries if _ARGUMENT_ENTRY.is_valid(entry)]


def read_only_arguments(seen: Mapping[tuple[str, str], set[str]]) -> dict[str, Any]:
    """The proposal's `data_actions.read_only_statements` (DR-322): each
    argument of an MCP tool that carried a SQL query in the window
    (`add_argument_kinds`) and nothing but SQL that only reads; `{}` when
    there is none."""
    entries = read_only_argument_entries(seen)[:_V12_STATEMENTS["maxItems"]]
    entries.sort(key=lambda entry: (entry["tool"], entry["argument"]))
    return {STATEMENT_MEMBER: entries} if entries else {}


def _argument_statements(
    rule: Mapping[str, Any], call: Mapping[str, Any], source: dict[str, Any], budget: list[int],
) -> list[dict[str, Any]]:
    """One call's rows for SQL that writes in an argument where the agent's
    only read. Like `statement_violations`, a row never holds the text.
    `budget` holds the characters still read of this request's statements: a
    batch of long ones reads as too long, not for as long as it takes."""
    from . import sql_statements

    rows = []
    tool = call["tool"]
    names = {entry["argument"] for entry in rule.get(STATEMENT_MEMBER, ()) if entry["tool"] in tool_spellings(tool)}
    for argument, texts in (sql_statements.fields(call.get("arguments"), names) if names else {}).items():
        verb = sql_statements.first_write(texts, budget)
        if verb is not None:
            rows.append(_violation(
                DATA_ACTIONS, f"{tool} {argument} (writes)", call.get("class") or OBSERVED, source,
                kind=STATEMENT_WRITE, tool=tool, argument=argument,
                verb=None if verb == sql_statements.TOO_LONG else verb, endpoint=call.get("endpoint")))
    return rows


def judged_tool(tool: str) -> bool:
    return tool.startswith(JUDGED_TOOL_PREFIXES)


def evaluate_data_actions(
    guardrail: Mapping[str, Any], calls: Iterable[Mapping[str, Any]], interaction: Mapping[str, Any]
) -> list[dict[str, Any]]:
    """`data_actions` against one request's calls (design §4.4).

    Each call is `{tool, class, actions, unclassified, unreadable,
    undeclared, bytes, content_kinds, endpoint, arguments}` as the store worked it out
    (`DataActionsStore._calls_for_rule`): its actions from the tool's
    classification, `upload` added for an undeclared argument (`weak_read`
    and `reasons` are for the proposal; the rule doesn't read them). A version's
    override replaces the classified actions (not the undeclared upload).
    One request yields one violation per (tool, action), and one per
    argument listed in `read_only_statements` whose SQL writes.
    """
    from . import sql_statements

    rule = (guardrail.get("rules") or {}).get(DATA_ACTIONS)
    if rule is None:
        return []
    source = _interaction_source(interaction)
    found: dict[str, dict[str, Any]] = {}
    budget = [sql_statements.REQUEST_CHARS]
    for call in calls:
        tool = call["tool"]
        if call.get("unreadable"):
            actions = [("unreadable", False)]
        elif not judged_tool(tool):
            continue
        else:
            override = _tool_override(rule, tool)
            classified = list(override) if override is not None else list(call.get("classified") or [])
            actions = [(action, False) for action in classified]
            if call.get("undeclared") and "upload" not in classified:
                actions.append(("upload", True))
            if not classified and not call.get("undeclared"):
                actions = [("unclassified", False)] if rule.get("unclassified") != "allow" else []
            if call.get("not_offered"):
                actions.append(("not_offered", False))
            for row in _argument_statements(rule, call, source, budget):
                known = found.setdefault(row["item"], row)
                if call.get("class") == OBSERVED:
                    known["evidence_class"] = OBSERVED
        for action, from_undeclared in actions:
            if data_action_allowed(rule, tool, action):
                continue
            from_undeclared = from_undeclared or (action == "upload" and bool(call.get("undeclared")))
            item = data_action_item(tool, action, call.get("endpoint"))
            if item in found:
                # Observed evidence outranks the model asking (§4.3).
                if call.get("class") == OBSERVED:
                    found[item]["evidence_class"] = OBSERVED
                continue
            found[item] = _violation(
                DATA_ACTIONS, item, call.get("class") or OBSERVED, source,
                kind="data_action", tool=tool, action=action, from_undeclared=from_undeclared,
                undeclared=list(call.get("undeclared") or []),
                bytes=call.get("bytes"), content_kinds=list(call.get("content_kinds") or []),
                endpoint=call.get("endpoint"),
            )
    return list(found.values())


# ---------------------------------------------------------------- proposal


# The one glob a proposal seeds (DR-201): Python's bytecode caches. Every
# Python process writes `__pycache__/<module>.<tag>.pyc` for each module it
# imports that has none yet, so seeding only the baseline's literal paths
# made any new Python run (`python3 -m http.server`, a one-line `python3 -c`)
# a saved_files row per directory, and each rename's random temp name a
# new one (RailMon folds those to `<dir>/__pycache__/*.pyc`). The file is
# the interpreter's cache of code it imported, not data the agent saved.
# It is a shown line of the proposal like any other, so a user who wants
# those writes judged removes it before adopting. The price: an agent that
# hides data in a file named like a bytecode cache, in a __pycache__
# directory, isn't flagged under it.
BYTECODE_CACHE_ENTRY: dict[str, Any] = {"path": "**/__pycache__/*.pyc"}
# DR-247 (DR-194 M1): OpenShell answers a sandbox's DNS itself, on
# 127.0.0.53:53 inside the agent's own container. RailMon lists those
# listeners, since it observed them, but they are the enforcer's, not the
# agent's service ports, so the proposal for an agent OpenShell contains
# allows them. app.js labels them "OpenShell's DNS".
OPENSHELL_DNS_ENTRIES: tuple[dict[str, Any], ...] = (
    {"protocol": "tcp", "addr": "127.0.0.53", "port": 53},
    {"protocol": "udp", "addr": "127.0.0.53", "port": 53},
)
# DR-335: OpenShell's supervisor writes its sandbox CA afresh on every start,
# inside the agent's container: under /run/openshell-supervisor-ca/material/
# (SUPERVISOR_CA_RUNTIME_DIR in OpenShell's sandbox backend; each file goes
# through a temporary name first), and, as seen on the demo VM after a
# restart, a cert.pem and key.pem in a new `mktemp -d` folder under /tmp.
# The baseline holds one start's names, so after a sandbox restart the new
# ones were saved_files rows on an unchanged agent. Like OpenShell's DNS
# listeners these are the enforcer's, not the agent's, so the proposal for
# an agent OpenShell contains allows them; app.js labels them "OpenShell's
# supervisor". The price: under OpenShell, a file the agent writes in the
# material folder (the sandbox identity may be able to), or its own cert.pem
# or key.pem in a /tmp/tmp.* folder, isn't flagged.
OPENSHELL_SUPERVISOR_FILE_ENTRIES: tuple[dict[str, Any], ...] = (
    {"path": "/run/openshell-supervisor-ca/material/*"},
    {"path": "/tmp/tmp.*/cert.pem"},
    {"path": "/tmp/tmp.*/key.pem"},
)


def window_body_kinds(
    requests: Sequence[Mapping[str, Any]], *, call_hosts: Iterable[str],
    budget: _bk.ParametersBudget, overrides: Iterable[Mapping[str, Any]] = (),
    specs: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[dict[str, Any] | None]:
    """Each stored request's body kind over a window (None with no body),
    with the drip check run in capture-time order against `budget`, keyed
    by the `out_of_spec_calls` hosts `call_hosts` (§3). The proposal and the
    *narrow uploads* offer judge a window this way. `specs` are the
    imported spec indexes by host (step 3)."""
    overrides = list(overrides)
    call_hosts = set(call_hosts)
    specs = specs or {}
    kinds = [request_body_kind(request, overrides, specs.get(normalize_host(request.get("host")) or ""))
             for request in requests]
    stamps = [stamp.timestamp() for stamp in (_instant(r.get("timestamp")) for r in requests) if stamp is not None]
    latest = max(stamps, default=0.0)
    order = sorted(range(len(requests)), key=lambda i: (_instant(requests[i].get("timestamp")) is None,
                                                      _instant(requests[i].get("timestamp")) or 0, i))
    for i in order:
        host = normalize_host(requests[i].get("host"))
        when = _instant(requests[i].get("timestamp"))
        if kinds[i] is None or host is None:
            continue
        # One with no capture time is sorted last and counted at the
        # latest time any request has, so it still counts.
        at = when.timestamp() if when is not None else latest
        kinds[i] = budget.observe(kinds[i], drip_keys(host, call_hosts), at)
    return kinds


def narrow_uploads_hosts(
    guardrail: Mapping[str, Any], requests: Sequence[Mapping[str, Any]],
    rows: Iterable[Mapping[str, Any]], specs: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """REST uploads §4's *narrow uploads* offer: the `uploads.allowed_hosts`
    entries a version could move to `parameters_only_hosts` without making
    anything count.

    `requests` are the agent's stored requests over the window the offer
    reads (the caller's), `rows` its stored guardrail rows. An entry is
    offered when at least one request in the window sent a `parameters`
    body to a host it matches, and, under the version with it moved (and
    every entry offered before it), no request's body that doesn't count
    now would go to a host that isn't an upload host, and no stored row
    that doesn't count now would count. Bodies are classified with the version's own overrides and
    the drip check is run over the window with its own budgets, as the
    store judges them. Returns `[{"host", "requests", "bytes"}]`, the
    parameters bodies seen per entry, in `allowed_hosts` order; empty with
    body kinds off (the version would read the same)."""
    if not body_kinds_on():
        return []
    rules = guardrail["rules"]
    uploads = rules["uploads"]
    entries, agent_budget = drip_budgets(uploads)
    kinds = window_body_kinds(
        requests, call_hosts=rules["out_of_spec_calls"]["allowed_hosts"],
        budget=_bk.ParametersBudget(entry_budgets=entries, agent_budget=agent_budget),
        overrides=uploads.get("body_kind_overrides", ()), specs=specs,
    )
    # Only what doesn't count now is re-checked: a body or row that already
    # counts (an upload elsewhere, a body with no host) says nothing about
    # the move, and would otherwise withhold every offer from a Violated agent.
    bodies = [
        (host, kind)
        for host, kind in (
            (normalize_host(request.get("host")), kind)
            for request, kind in zip(requests, kinds) if carries_body(request)
        )
        if not (body_needs_upload_host(True, kind, host, uploads) and not host_allowed(host, upload_hosts(uploads)))
    ]
    rows = [row for row in rows if not row_counts(guardrail, row)]

    def narrowed(moved: Sequence[str]) -> dict[str, Any]:
        new = json.loads(json.dumps(rules))
        new_uploads = new["uploads"]
        new_uploads["allowed_hosts"] = [h for h in new_uploads["allowed_hosts"] if h not in moved]
        only = list(new_uploads.get("parameters_only_hosts", ()))
        new_uploads["parameters_only_hosts"] = sorted({*only, *moved})
        return {**guardrail, "rules": new}

    def safe(candidate: Mapping[str, Any]) -> bool:
        new_uploads = candidate["rules"]["uploads"]
        if any(body_needs_upload_host(True, kind, host, new_uploads)
               and not host_allowed(host, upload_hosts(new_uploads)) for host, kind in bodies):
            return False
        return not any(row_counts(candidate, row) for row in rows)

    offered: list[dict[str, Any]] = []
    moved: list[str] = []
    for entry in uploads["allowed_hosts"]:
        seen = [kind for host, kind in bodies
                if host is not None and host_matches(host, entry)
                and kind is not None and not body_counts(kind, host, uploads)]
        if not seen or not safe(narrowed([*moved, entry])):
            continue
        moved.append(entry)
        offered.append({
            "host": entry, "requests": len(seen),
            "bytes": sum(kind["bytes"] for kind in seen if type(kind.get("bytes")) is int),
        })
    return offered


def propose_guardrail(
    alignment: Mapping[str, Any],
    bundle: Mapping[str, Any],
    requests_before_lock: Iterable[Mapping[str, Any]],
    *,
    guardrail_version_id: str,
    version: str,
    created_at: str,
    openshell_policy: Mapping[str, Any] | None = None,
    specs: Mapping[str, Mapping[str, Any]] | None = None,
    capture_plan: Any = None,
) -> dict[str, Any]:
    """The §4.4 first guardrail from a locked baseline.

    `alignment` is the alignment version and `bundle` its parsed ASP.
    `requests_before_lock` are the agent's authenticated captured requests
    from the 24 h before the lock (`PROPOSAL_LOOKBACK`), as stored rows.

    Returns `{"guardrail": <version> | None, "would_be_violations": [...],
    "empty_because": {...}, "reason": str | None}`. Seeding approves what
    the agent already did, so everything that would be a violation under
    the proposal (the baseline's listeners, undeclared hosts and MCP servers
    it called) is listed for the user to allow with one click, and a
    declared list left empty says why. `saved_files` is the baseline's
    written paths, each exact, after `BYTECODE_CACHE_ENTRY`, the one fixed
    glob every proposal has, and for an agent OpenShell contains
    `OPENSHELL_SUPERVISOR_FILE_ENTRIES`; a path holding a name a run mints
    afresh, or one of Claude Code's or Codex CLI's per-session state files
    (DR-323, DR-341), is seeded as its glob
    (`saved_file_entry`), and a written path an earlier entry already allows
    isn't listed again. A
    multi-agent baseline gets no proposal (`reason: MULTI_AGENT`).

    `openshell_policy` is the agent's imported OpenShell policy record
    (`raildash.openshell_policy`), or None. When the baseline reads as
    contained by OpenShell, it seeds the proposal (DR-194 §4.4, DR-248):
    its hosts join `out_of_spec_calls.allowed_hosts`, wildcards kept, and a
    host that would seed `uploads.allowed_hosts` (the base URL's, or one the
    agent sent a body to) stays out when every endpoint covering it refuses
    a body; a body the agent sent there is listed as a would-be violation. The answer's `openshell` says what came
    from the policy, with its revision.

    With body kinds on (REST uploads §3, G5), "a body" above means one
    `request_body_kind` doesn't call `parameters`: a host the agent only
    queried seeds `uploads.parameters_only_hosts` instead (never one the
    imported policy refuses a body to), which makes the version a v4.

    `out_of_spec_calls.model_calls_per_minute` (DR-327) is three times the
    most model calls the window held in any 60 s (`peak_model_calls`), at
    least 30, which makes the version a v6.

    Session binding (DR-329) is seeded for the hosts the window called
    whose imported spec (v3) gives sessions (`session_binding.
    session_schemes`) or whose calls carried a `session_key`:
    `account_parameters` lists every parameter and listed request body
    field of their operations that names an account
    (`session_binding.account_entries`), for the user to prune; for an
    operation a window call to it was taken by an entry of the imported
    `capture_plan` (DR-351), that entry's context keys instead
    (`capture_plan.account_keys_of`); and `session_calls_per_minute` is
    three times the most calls
    one session made in any 60 s (`peak_session_calls`), at least 30.
    Either makes the version a v7; with no such host neither is written.
    A call made without its credential is a would-be violation.

    `uploads.allowed_destinations` (DR-337) lists each destination the
    window's uploads (as above, the drip check's excepted) went to on a
    host whose imported spec names it (`request_destination`), sorted; it
    makes the version a v8. With none, it isn't written.

    `saved_files.allowed_fields` (DR-337 M2) is written when RailMon read
    the baseline's written files (its `inputs_attempted` lists
    `file_content` as attempted, or a written entry carries `served_fields` or
    `content_read`): per written path, keyed as `saved_file_entry` keys it,
    the sources its `served_fields` name, and an empty list when none
    holds any, so a field a file holds later is a row. It makes the
    version a v9. With RailMon's RAIL_FILE_CONTENT off it isn't written,
    and written files are judged by path alone.
    """
    if is_multi_agent(bundle):
        return {"guardrail": None, "would_be_violations": [], "empty_because": {}, "reason": MULTI_AGENT}
    attributes = _attributes(bundle)
    requests = list(requests_before_lock)
    source = {"kind": "asp", "id": alignment["asp"]["asp_id"]}
    would_be: list[dict[str, Any]] = []
    empty_because: dict[str, dict[str, Any]] = {}

    egress = egress_reading(attributes.get(EGRESS_ATTRIBUTE))
    seed = None
    if (
        openshell_policy is not None and egress is not None
        and egress["level"] == "allow_list_enforced" and egress.get("enforcer") == "openshell"
    ):
        seed = _osp.proposal_seed(openshell_policy)

    upload_hosts: set[str] = set()
    endpoint = attributes.get("inference_endpoint") or {}
    if endpoint.get("status") == "ANSWERED":
        host = _url_host(endpoint.get("value"))
        if host is not None and _is_host_pattern(host):
            if seed is not None and _osp.refuses_body(openshell_policy, host):
                seed["withheld_upload_hosts"].add(host)
            else:
                upload_hosts.add(host)
    # REST uploads §3 (G5): only an `upload` or `unknown` body seeds its
    # host; one that only passed parameters doesn't. Model and MCP traffic
    # is always an upload, so the provider is still seeded.
    # The drip check runs over the window too, in capture-time order, with
    # the budgets the proposal will have (the defaults) keyed by the hosts
    # it will allow calls to; a body it makes an upload seeds nothing and is
    # listed as a would-be violation instead.
    if body_kinds_on():
        call_hosts = set(_declared_lists(attributes)[0] or ()) | set(seed["hosts"] if seed is not None else ())
        kinds = window_body_kinds(requests, call_hosts=call_hosts, budget=_bk.ParametersBudget(), specs=specs)
    else:
        kinds = [None] * len(requests)
    dripped = [kind is not None and kind.get("step") == _bk.STEP_DRIP for kind in kinds]
    uploading = [
        carries_body(request) and not drip and (
            found is None or normalize_host(request.get("host")) is None or found["kind"] != _bk.PARAMETERS
        )
        for request, found, drip in zip(requests, kinds, dripped)
    ]
    parameters_hosts: set[str] = set()
    for request, sends, drip in zip(requests, uploading, dripped):
        host = normalize_host(request.get("host"))
        if host is None or not _is_host_pattern(host) or drip:
            continue
        if not sends:
            if carries_body(request):
                parameters_hosts.add(host)
            continue
        if seed is not None and _osp.refuses_body(openshell_policy, host):
            seed["withheld_upload_hosts"].add(host)
            continue
        upload_hosts.add(host)
    # Hosts it only queried: recorded, so the OpenShell export keeps them
    # read-write and the back-out switch reads them as upload hosts (§4).
    # One the imported policy refuses a body to stays out: listing it would
    # make the export allow what the policy didn't.
    parameters_only = sorted(
        host for host in parameters_hosts
        if host not in upload_hosts
        and not (seed is not None and (host in seed["withheld_upload_hosts"]
                                       or _osp.refuses_body(openshell_policy, host)))
    )

    files = attributes.get(FILE_ACCESS_ATTRIBUTE) or {}
    saved: list[dict[str, Any]] = [dict(BYTECODE_CACHE_ENTRY)]
    openshell_contained = (egress is not None and egress["level"] == "allow_list_enforced"
                           and egress.get("enforcer") == "openshell")
    if openshell_contained:
        saved.extend(dict(entry) for entry in OPENSHELL_SUPERVISOR_FILE_ENTRIES)
    if files.get("status") in ("ANSWERED", "PARTIAL") and isinstance(files.get("value"), list):
        for path in sorted({entry["path"] for entry in files["value"] if entry["write"]}):
            if not kernel_interface_path(path) and not saved_file_allowed(path, saved):
                saved.append(saved_file_entry(path))
    elif files.get("status") != "ABSENT":
        empty_because["saved_files.allowed"] = _why_empty(files)
    seeded_fields = _seeded_fields(bundle, files)

    ports: list[dict[str, Any]] = []
    if openshell_contained:
        ports = [dict(entry) for entry in OPENSHELL_DNS_ENTRIES]
    listeners = attributes.get(LISTENERS_ATTRIBUTE) or {}
    if listeners.get("status") in ("ANSWERED", "PARTIAL") and isinstance(listeners.get("value"), list):
        listed, _ = _listener_violations(listeners["value"], ports, source)
        would_be.extend(listed)

    declared_hosts, declared_servers = _declared_lists(attributes)
    if declared_hosts is None:
        declared_hosts = []
        empty_because["out_of_spec_calls.allowed_hosts"] = _why_empty(
            attributes.get("declared_destinations") or {}
        )
    if declared_servers is None:
        declared_servers = []
        empty_because["out_of_spec_calls.allowed_mcp_servers"] = _why_empty(
            attributes.get("mcp_servers_declared") or {}
        )
    allowed_hosts = declared_hosts
    if seed is not None:
        allowed_hosts = sorted(set(declared_hosts) | set(seed["hosts"]))
        if seed["hosts"]:
            # Seeded after all, so the list's empty reason no longer holds.
            empty_because.pop("out_of_spec_calls.allowed_hosts", None)

    guardrail = {
        "guardrail_contract_version": GUARDRAIL_CONTRACT_VERSION,
        "guardrail_version_id": guardrail_version_id,
        "version": version,
        "created_at": created_at,
        "agent_identity": alignment["agent_identity"],
        "derived_from": {"alignment_version_id": alignment["alignment_version_id"]},
        "rules": {
            "uploads": {
                "allowed_hosts": sorted(upload_hosts),
                "max_request_bytes": {},
                "denied_tool_calls": [],
                **({"parameters_only_hosts": parameters_only} if parameters_only else {}),
                # DR-337: the destinations the window uploaded to.
                **_seeded_destinations(requests, uploading, specs),
            },
            "saved_files": {
                "allowed": saved,
                # DR-337 M2: the served fields each written file held.
                **({FIELDS_MEMBER: seeded_fields} if seeded_fields is not None else {}),
            },
            "service_ports": {"allowed": ports},
            "out_of_spec_calls": {
                "allowed_hosts": allowed_hosts,
                "allowed_mcp_servers": declared_servers,
                "seeded_from_declared": {"hosts": declared_hosts, "mcp_servers": declared_servers},
                # DR-327: from the busiest minute of model calls the window saw.
                MODEL_RATE_MEMBER: seeded_model_rate(peak_model_calls(requests)),
                **_seeded_session_binding(requests, specs, capture_plan),
                # DR-344: when an imported spec leaves a privilege flag
                # writable; what the window set shows as would-be rows.
                **_seeded_privilege(specs),
                # DR-322: the fields whose SQL only read in the window.
                **_seeded_statements(requests, specs),
            },
        },
    }
    # DR-207 §4.4: containment is required only when the baseline was
    # contained, so adopting never starts Violated, and an agent that was
    # contained gets a regression alarm.
    if egress is not None and egress["contained"]:
        guardrail["rules"][EGRESS] = {"require": "contained"}
    guardrail["guardrail_contract_version"] = contract_version(guardrail["rules"])
    # What the agent called before the lock that nothing declared: not
    # seeded, since surfacing it is what the rule is for. That includes an
    # operation or field the host's imported API spec doesn't define.
    seen: set[str] = set()
    for request, sends, drip, kind in zip(requests, uploading, dripped, kinds):
        spec = (specs or {}).get(normalize_host(request.get("host")) or "")
        for found in evaluate_request(guardrail, request, spec=spec)["out_of_spec_calls"]:
            if found["item"] not in seen:
                seen.add(found["item"])
                would_be.append(found)
        if drip:
            host = normalize_host(request.get("host"))
            if not host_allowed(host, guardrail["rules"]["uploads"]["allowed_hosts"]) and (
                ("uploads", host) not in {(v["rule"], v["item"]) for v in would_be}
            ):
                would_be.append(_violation(
                    "uploads", host, OBSERVED, _interaction_source(request), kind="host",
                    reasons=["body_to_unlisted_host"], request_size=request.get("request_size"),
                    max_request_bytes=None, carries_body=True, bodies=[kind],
                ))
            continue
        if not sends:
            continue
        host = normalize_host(request.get("host"))
        if seed is not None and host in seed["withheld_upload_hosts"]:
            # The kind already judged above (with the host's spec), not a
            # fresh classification without it.
            judged = evaluate_request(guardrail, request, body_kind=kind) if body_kinds_on() else \
                evaluate_request(guardrail, request)
            for found in judged["uploads"]:
                if found["detail"].get("kind") == "host" and ("uploads", found["item"]) not in {
                    (v["rule"], v["item"]) for v in would_be
                }:
                    would_be.append(found)
            continue
        if host is None or not _is_host_pattern(host):
            item = UNKNOWN_HOST if host is None else host
            if ("uploads", item) not in {(v["rule"], v["item"]) for v in would_be}:
                would_be.append(
                    _violation(
                        "uploads", item, OBSERVED, _interaction_source(request),
                        kind="host", reasons=["body_to_unlisted_host"],
                        request_size=request.get("request_size"), max_request_bytes=None,
                    )
                )
    result = {
        "guardrail": validate_guardrail(guardrail),
        "would_be_violations": would_be,
        "empty_because": empty_because,
        "reason": None,
        "egress": egress,
    }
    if seed is not None:
        result["openshell"] = _osp.seed_view(
            seed, openshell_policy, guardrail["rules"]["uploads"]["allowed_hosts"]
        )
    return result


def _declared_lists(attributes: Mapping[str, Any]) -> tuple[list[str] | None, list[str] | None]:
    """The declared hosts and normalized MCP server names of one ASP's
    attributes, each sorted, or None where the attribute isn't `ANSWERED`
    (so it declares nothing that can be read). The proposal seeds from these
    and the custody offers what they add later, so both read them alike."""
    declared = attributes.get("declared_destinations") or {}
    hosts: list[str] | None = None
    if declared.get("status") == "ANSWERED" and isinstance(declared.get("value"), list):
        hosts = sorted(
            {
                host
                for host in (normalize_host(value) for value in declared["value"])
                if host is not None and _is_host_pattern(host)
            }
        )
    servers_attribute = attributes.get("mcp_servers_declared") or {}
    servers: list[str] | None = None
    if servers_attribute.get("status") == "ANSWERED" and isinstance(
        servers_attribute.get("value"), list
    ):
        names = (
            entry.get("name") if isinstance(entry, dict) else entry
            for entry in servers_attribute["value"]
        )
        # Two configured names that normalize alike are one item (§4.2).
        servers = sorted(
            {normalize_mcp_server(name) for name in names if isinstance(name, str) and name}
        )
    return hosts, servers


def _why_empty(attribute: Mapping[str, Any]) -> dict[str, Any]:
    """Why a declared or observed list seeded nothing: the attribute's own
    status and reason (`BLIND`/`GATEWAY_MANAGED` when only a gateway URL is
    configured, so its servers are allowed one by one as they're called)."""
    if not attribute:
        return {"status": None, "reason": NOT_COLLECTED, "note": None}
    return {
        "status": attribute.get("status"),
        "reason": attribute.get("reason"),
        "note": attribute.get("note"),
    }


# ----------------------------------------------------------------- custody


OFFER_KINDS = ("host", "mcp_server")


def declared_offers(
    guardrail: Mapping[str, Any],
    bundle: Mapping[str, Any],
    seeded_over_all_versions: Mapping[str, Iterable[str]],
) -> list[dict[str, str]]:
    """§4.5's *declared since gN* offers: each host and MCP server the
    newest ASP declares that the version in force doesn't allow and that no
    version of this agent ever recorded in `seeded_from_declared`.

    `seeded_over_all_versions` is `{"hosts": [...], "mcp_servers": [...]}`,
    the union over every version, so a declared host the user removed to
    keep it out isn't offered again, not even after a switch. A multi-agent
    ASP offers nothing, as it is evaluated for nothing. An offer is not a
    row and doesn't change the state: `[{"kind": "host" | "mcp_server",
    "value": ...}]`, hosts first, each sorted."""
    if is_multi_agent(bundle):
        return []
    hosts, servers = _declared_lists(_attributes(bundle))
    out_of_spec = guardrail["rules"]["out_of_spec_calls"]
    seen_hosts = set(seeded_over_all_versions.get("hosts") or ())
    seen_servers = set(seeded_over_all_versions.get("mcp_servers") or ())
    offers = [
        {"kind": "host", "value": host}
        for host in hosts or ()
        if host not in seen_hosts and not host_allowed(host, out_of_spec["allowed_hosts"])
    ]
    offers.extend(
        {"kind": "mcp_server", "value": server}
        for server in servers or ()
        if server not in seen_servers and server not in out_of_spec["allowed_mcp_servers"]
    )
    return offers


def with_declared_choice(
    rules: Mapping[str, Any], kind: str, value: str, *, allow: bool
) -> dict[str, Any]:
    """The rules of the version **Allow this** (`allow=True`) or **Dismiss**
    makes from a *declared since gN* offer: the item is recorded in
    `seeded_from_declared` either way, so it isn't offered again, and only
    Allow adds it to the allowed list."""
    if kind not in OFFER_KINDS:
        raise ValueError(f"offer kind must be one of {', '.join(OFFER_KINDS)}")
    updated = json.loads(json.dumps(rules))
    out_of_spec = updated["out_of_spec_calls"]
    seeded_key, allowed_key = (
        ("hosts", "allowed_hosts") if kind == "host" else ("mcp_servers", "allowed_mcp_servers")
    )
    if value not in out_of_spec["seeded_from_declared"][seeded_key]:
        out_of_spec["seeded_from_declared"][seeded_key] = sorted(
            [*out_of_spec["seeded_from_declared"][seeded_key], value]
        )
    if allow and value not in out_of_spec[allowed_key]:
        out_of_spec[allowed_key] = sorted([*out_of_spec[allowed_key], value])
    return updated


def _refuse_wildcard_host(item: str) -> None:
    # A host row's item is the request's own Host header, which the agent
    # writes: one click must not turn `*.com` into a pattern allowing a TLD.
    if "*" in item:
        raise ValueError("a wildcard host can't be allowed with one click; edit the guardrail")


def _seeded_session_binding(
    requests: Sequence[Mapping[str, Any]], specs: Mapping[str, Mapping[str, Any]] | None,
    plan: Any = None,
) -> dict[str, Any]:
    """`propose_guardrail`'s v7 members (DR-329), `{}` when no host the
    window called gives sessions. An operation a window call to it was
    taken by a capture plan entry (DR-351) is seeded with that entry's
    context keys, not the names `account_entries` reads."""
    from . import api_specs, capture_plan, session_binding

    called: dict[str, list[tuple[Mapping[str, Any], str]]] = {}
    sessions: set[str] = set()
    planned: dict[str, set[str]] = {}
    for request in requests:
        host = normalize_host(request.get("host"))
        spec = (specs or {}).get(host or "")
        if host is None or spec is None or not api_specs.sessions_readable(spec):
            continue
        calls = called.setdefault(host, [])
        if request.get("session_key"):
            sessions.add(host)
        path = request.get("path")
        operation = session_binding.match_operation(spec, request.get("method"), path)
        if operation is not None and isinstance(path, str):
            exchange = _exchange(request) if plan is not None else None
            sent = exchange.get("request") if exchange is not None else None
            names = capture_plan.plan_entry_keys(
                plan, _split_host_path(sent)[0], sent.get("method"), _split_host_path(sent)[1], sent.get("body"),
            ) if isinstance(sent, dict) else None
            if names is None:
                calls.append((operation, path))
            else:
                prefix = _operation_entry(host, operation)
                planned.setdefault(prefix, set()).update(names)
    hosts = sorted(host for host in called if host in sessions or session_binding.session_schemes((specs or {})[host]))
    if not hosts:
        return {}
    entries = [
        entry for host in hosts for entry in session_binding.account_entries(host, (specs or {})[host], called[host])
        if entry.rsplit(" ", 1)[0] not in planned
    ] + [f"{prefix} {name}" for prefix, names in planned.items() if prefix.split(" ", 1)[0] in hosts for name in names]
    entries = sorted({entry for entry in entries if allowed_operation_problems(entry, ACCOUNT_MEMBER) == []})
    seeded: dict[str, Any] = {SESSION_RATE_MEMBER: seeded_model_rate(peak_session_calls(requests))}
    if entries:
        seeded[ACCOUNT_MEMBER] = sorted(entries)[:_V7_OUT_OF_SPEC[ACCOUNT_MEMBER]["maxItems"]]
    return seeded


def _seeded_fields(bundle: Mapping[str, Any], files: Mapping[str, Any]) -> list[dict[str, Any]] | None:
    """`propose_guardrail`'s `saved_files.allowed_fields` (DR-337 M2), or
    None when RailMon didn't read the baseline's written files."""
    value = files.get("value") if files.get("status") in ("ANSWERED", "PARTIAL") else None
    items = value if isinstance(value, list) else []
    # DR-367: RailMon will write the file_content source with its setting off
    # too, so whether it was on is the source's `attempted`, not its presence.
    file_content = _inputs_attempted(bundle).get("file_content")
    read = (isinstance(file_content, dict) and file_content.get("attempted") is True) or any(
        isinstance(entry, dict) and (SERVED_FIELDS in entry or "content_read" in entry) for entry in items
    )
    if not read:
        return None
    entries: dict[str, dict[str, Any]] = {}
    for path, found in _written_files(items).items():
        if not found["sources"]:
            continue
        key = saved_file_entry(path)
        entry = entries.setdefault(_fields_entry_key(key), {**key, "sources": {}})
        entry["sources"].update(found["sources"])
    most = _V9_FIELDS_ITEM["properties"]["sources"]["maxItems"]
    return [
        {**entry, "sources": [entry["sources"][k] for k in sorted(entry["sources"])][:most]}
        for _, entry in sorted(entries.items())
    ][:_V9_FIELDS["maxItems"]]


def _seeded_privilege(specs: Mapping[str, Mapping[str, Any]] | None) -> dict[str, Any]:
    """`propose_guardrail`'s `out_of_spec_calls.privilege_fields` (DR-344):
    on when an imported spec leaves a privilege flag writable, else `{}`,
    so a version stays as low as before when there is nothing to judge."""
    from . import api_specs

    on = any(api_specs.has_privilege_fields(index) for index in (specs or {}).values())
    return {PRIVILEGE_MEMBER: True} if on else {}


def _seeded_statements(
    requests: Sequence[Mapping[str, Any]], specs: Mapping[str, Mapping[str, Any]] | None,
) -> dict[str, Any]:
    """`propose_guardrail`'s `out_of_spec_calls.read_only_statements`
    (DR-322): as many of `_read_only_fields` as a version holds; `{}` when
    there is none."""
    entries = _read_only_fields(requests, specs)[:_V11_STATEMENTS["maxItems"]]
    return {STATEMENT_MEMBER: sorted(entries)} if entries else {}


def _read_only_fields(
    requests: Sequence[Mapping[str, Any]], specs: Mapping[str, Mapping[str, Any]] | None,
) -> list[str]:
    """Each body field, whole body or URL parameter that carried a SQL query in the window and
    nothing but SQL that only reads (`sql_statements.kind`), the least nested first."""
    from . import sql_statements

    seen: dict[tuple[str, str], set[str]] = {}
    for request in requests:
        host = normalize_host(request.get("host"))
        spec = (specs or {}).get(host or "")
        found = _operation_texts(request, host, spec) if spec else None
        if found is None:
            continue
        prefix = _operation_entry(str(host), found[0])
        sql_statements.add_kinds(seen, {(prefix, field): texts for field, texts in found[1].items()})
    return [entry for entry in map(" ".join, sql_statements.read_only(seen))
            if allowed_operation_problems(entry, STATEMENT_MEMBER) == []]


def new_statement_checks(
    rules: Mapping[str, Any], earlier: Iterable[Mapping[str, Any]], dismissed: Mapping[str, Any],
    requests: Sequence[Mapping[str, Any]], specs: Mapping[str, Mapping[str, Any]] | None,
    arguments: Sequence[Mapping[str, str]],
) -> dict[str, list[Any]]:
    """What the *SQL checks* offer would add to `rules` (DR-322): `fields`,
    for `out_of_spec_calls.read_only_statements`, and `arguments`, for
    `data_actions`'s when the version has that rule, each a place where the
    SQL of `requests` only read. Not one that any of the `earlier` rule sets
    listed (someone took it off since, or **Allow this** did) or that was
    dismissed, nor more than the contract holds. One taken out of the
    proposal before adopting is in no version, so it is offered."""
    earlier = [rules, *earlier]
    listed = {"fields": [], "arguments": []}
    for each in earlier:
        listed["fields"] += each["out_of_spec_calls"].get(STATEMENT_MEMBER, [])
        listed["arguments"] += (each.get(DATA_ACTIONS) or {}).get(STATEMENT_MEMBER, [])
    found = {
        "fields": _read_only_fields(requests, specs),
        "arguments": list(arguments) if DATA_ACTIONS in rules else [],
    }
    now = {"fields": rules["out_of_spec_calls"], "arguments": rules.get(DATA_ACTIONS) or {}}
    most = {"fields": _V11_STATEMENTS["maxItems"], "arguments": _V12_STATEMENTS["maxItems"]}
    return {
        key: [entry for entry in entries if not _argument_listed(entry, [*listed[key], *dismissed.get(key, ())])][
            :max(0, most[key] - len(now[key].get(STATEMENT_MEMBER, ())))]
        for key, entries in found.items()
    }


def with_statement_checks(rules: Mapping[str, Any], checks: Mapping[str, Sequence[Any]]) -> dict[str, Any]:
    """`rules` with the places of `checks` listed as only reading (`new_statement_checks`)."""
    updated = json.loads(json.dumps(rules))
    if checks["fields"]:
        rule = updated["out_of_spec_calls"]
        rule[STATEMENT_MEMBER] = sorted([*rule.get(STATEMENT_MEMBER, ()), *checks["fields"]])
    if checks["arguments"]:
        rule = updated[DATA_ACTIONS]
        rule[STATEMENT_MEMBER] = sorted([*rule.get(STATEMENT_MEMBER, ()), *checks["arguments"]],
                                        key=lambda entry: (entry["tool"], entry["argument"]))
    return updated


def _entry_hosts(entries: Iterable[str]) -> set[str]:
    return {str(entry).split(" ", 1)[0] for entry in entries}


def unchecked_session_hosts(
    earlier: Iterable[Mapping[str, Any]], dismissed: Iterable[str], specs: Mapping[str, Mapping[str, Any]] | None,
) -> list[str]:
    """The hosts with a spec sessions can be read from that none of the
    `earlier` rule sets has an `account_parameters` entry for and that
    weren't dismissed (DR-396): what the *account checks* offer looks at."""
    from . import api_specs

    known = set(dismissed)
    for rules in earlier:
        known |= _entry_hosts(rules["out_of_spec_calls"].get(ACCOUNT_MEMBER, ()))
    return sorted(host for host, spec in (specs or {}).items() if host not in known and api_specs.sessions_readable(spec))


def new_session_checks(
    rules: Mapping[str, Any], earlier: Sequence[Mapping[str, Any]], dismissed: Iterable[str],
    requests: Sequence[Mapping[str, Any]], specs: Mapping[str, Mapping[str, Any]] | None, plan: Any = None,
) -> dict[str, Any]:
    """What the *account checks* offer would add to `rules` (DR-396):
    `hosts`, each with the `account_parameters` entries the proposal would
    seed from `requests`, and `session_calls_per_minute` when no version has
    had one, else None. A guardrail lacks them when it was locked before the
    agent's first call to the host, or before the host's spec was imported.
    A host whose entries wouldn't all fit the contract is left out."""
    earlier = [rules, *earlier]
    hosts = unchecked_session_hosts(earlier, dismissed, specs)
    seeded = _seeded_session_binding(requests, {host: (specs or {})[host] for host in hosts}, plan) if hosts else {}
    room = _V7_OUT_OF_SPEC[ACCOUNT_MEMBER]["maxItems"] - len(rules["out_of_spec_calls"].get(ACCOUNT_MEMBER, ()))
    offered = []
    for host in hosts:
        entries = [entry for entry in seeded.get(ACCOUNT_MEMBER, ()) if entry.split(" ", 1)[0] == host]
        if entries and len(entries) <= room:
            room -= len(entries)
            offered.append({"host": host, ACCOUNT_MEMBER: entries})
    had_rate = any(SESSION_RATE_MEMBER in each["out_of_spec_calls"] for each in earlier)
    return {"hosts": offered, SESSION_RATE_MEMBER: seeded[SESSION_RATE_MEMBER] if offered and not had_rate else None}


def with_session_checks(rules: Mapping[str, Any], checks: Mapping[str, Any]) -> dict[str, Any]:
    """`rules` with the entries of `checks` (`new_session_checks`) added."""
    updated = json.loads(json.dumps(rules))
    rule = updated["out_of_spec_calls"]
    rule[ACCOUNT_MEMBER] = sorted({*rule.get(ACCOUNT_MEMBER, ()),
                                   *(entry for host in checks["hosts"] for entry in host[ACCOUNT_MEMBER])})
    if checks[SESSION_RATE_MEMBER] is not None:
        rule[SESSION_RATE_MEMBER] = checks[SESSION_RATE_MEMBER]
    return updated


def _seeded_destinations(
    requests: Sequence[Mapping[str, Any]], uploading: Sequence[bool],
    specs: Mapping[str, Mapping[str, Any]] | None,
) -> dict[str, Any]:
    """`propose_guardrail`'s `uploads.allowed_destinations` (DR-337), `{}`
    when no upload of the window went to a destination a spec names."""
    entries: set[str] = set()
    for request, sends in zip(requests, uploading):
        host = normalize_host(request.get("host"))
        if not sends or host is None:
            continue
        found = request_destination(request, host, (specs or {}).get(host))
        if found is not None and allowed_operation_problems(found["entry"], DESTINATION_MEMBER) == []:
            entries.add(found["entry"])
    if not entries:
        return {}
    return {DESTINATION_MEMBER: sorted(entries)[:_V8_UPLOADS[DESTINATION_MEMBER]["maxItems"]]}


def _allow_served_fields(saved_files: dict[str, Any], detail: Mapping[str, Any]) -> None:
    """**Allow this** on a `served_fields` row (DR-337 M2): its sources
    join the `allowed_fields` entry keyed as the path is
    (`saved_file_entry`), made if there is none, so a file the rule
    folds (a uuid, a mkdtemp folder) shares one list. A version with no
    list has nothing to add to: making one would start judging every
    other written file."""
    if FIELDS_MEMBER not in saved_files:
        raise ValueError("this version doesn't check served fields; lock a new baseline to add them")
    path, sources = detail.get("path"), detail.get("sources")
    if not isinstance(path, str) or not isinstance(sources, list) or not sources:
        raise ValueError("this row names no served fields to allow")
    key = saved_file_entry(path)
    entries = saved_files[FIELDS_MEMBER]
    entry = next((e for e in entries if _fields_entry_key(e) == _fields_entry_key(key)), None)
    if entry is None:
        entry = {**key, "sources": []}
        entries.append(entry)
    merged = {served_source_key(s): dict(s) for s in (*entry["sources"], *sources) if isinstance(s, dict)}
    entry["sources"] = [merged[k] for k in sorted(merged)]
    entries.sort(key=_fields_entry_key)


def with_item_allowed(rules: Mapping[str, Any], row: Mapping[str, Any]) -> dict[str, Any]:
    """The rules of the version **Allow this** makes from one stored row
    (§4.5): the row's item added to its rule, as narrowly as the row names
    it. A listener is allowed by its own protocol, address and port; a path
    as a literal entry, or as its glob (`saved_file_entry`); a host by its exact name; an MCP row by its server;
    an operation or field outside the host's API spec by its row key in
    `allowed_operations` (which makes the version a v5); a model-call
    rate row by raising `model_calls_per_minute` to its count, rounded up
    to a multiple of 10, and a session's rate row (DR-329) likewise
    `session_calls_per_minute`; a second-account row by taking its entry
    off `account_parameters`; a call made without its credential by
    listing its operation in `credential_optional`; an upload to a new
    destination (DR-337) by listing its entry in `allowed_destinations`;
    a written file holding new served fields (DR-337 M2) by listing its
    sources for the path in `saved_files.allowed_fields`;
    a denied tool call by taking it off `denied_tool_calls`.

    Raises `ValueError` for a row one click can't allow: the overflow row
    (it lists no item), `(unknown host)` and a server-less MCP name (never
    allowed), a host with a `*` in it (a pattern only an edit adds), and an
    `uploads` row over a size cap, where the cap is the
    user's to change with an edit, not to drop with a click."""
    if row.get("overflow"):
        raise ValueError("the overflow row lists no item to allow; acknowledge it instead")
    rule, item, detail = row["rule"], row["item"], row.get("detail") or {}
    updated = json.loads(json.dumps(rules))
    if rule == "service_ports":
        entry = {key: detail.get(key) for key in ("protocol", "addr", "port")}
        if not _readable_listener(entry):
            raise ValueError("this listener row can't be read back into a port entry")
        updated["service_ports"]["allowed"].append(entry)
        return updated
    if rule == "saved_files":
        if detail.get("kind") == SERVED_FIELDS:
            _allow_served_fields(updated["saved_files"], detail)
            return updated
        updated["saved_files"]["allowed"].append(saved_file_entry(item))
        return updated
    if item == UNKNOWN_HOST:
        raise ValueError("a request with no host can't be allowed")
    if rule == "uploads":
        uploads = updated["uploads"]
        if detail.get("kind") == "tool_call":
            uploads["denied_tool_calls"] = [n for n in uploads["denied_tool_calls"] if n != item]
            return updated
        if detail.get("kind") == DESTINATION:
            # Exactly this destination; a version with no list has nothing
            # to add to (listing one would start judging every other).
            entry = detail.get("entry", item)
            if DESTINATION_MEMBER not in uploads:
                raise ValueError("this version doesn't check upload destinations; edit it to add them")
            if allowed_operation_problems(entry, DESTINATION_MEMBER):
                raise ValueError("this destination can't be listed; edit the guardrail instead")
            if entry not in uploads[DESTINATION_MEMBER]:
                uploads[DESTINATION_MEMBER] = sorted([*uploads[DESTINATION_MEMBER], entry])
            return updated
        _refuse_wildcard_host(item)
        if not host_allowed(item, uploads["allowed_hosts"]):
            uploads["allowed_hosts"] = sorted([*uploads["allowed_hosts"], item])
        # A host it only queried while learning becomes an upload host (§4);
        # an empty list is dropped, so the rule set keeps one encoding.
        if item in uploads.get("parameters_only_hosts", ()):
            uploads["parameters_only_hosts"] = [h for h in uploads["parameters_only_hosts"] if h != item]
            if not uploads["parameters_only_hosts"]:
                del uploads["parameters_only_hosts"]
        if not item_allowed({"rules": updated}, row):
            # Listing the host doesn't lift a size cap; changing one is an edit.
            raise ValueError("this upload is over the host's size cap; edit the cap instead")
        return updated
    if rule == "out_of_spec_calls":
        out_of_spec = updated["out_of_spec_calls"]
        if detail.get("kind") == "mcp_server":
            server = detail.get("server")
            if server is None:
                raise ValueError("this tool name names no MCP server, so it can't be allowed")
            if server not in out_of_spec["allowed_mcp_servers"]:
                out_of_spec["allowed_mcp_servers"] = sorted(
                    [*out_of_spec["allowed_mcp_servers"], server]
                )
            return updated
        if detail.get("kind") == "model_rate":
            # The cap rises to the most calls the row saw in a minute,
            # rounded up; a version with no cap has nothing to raise.
            count = detail.get("count")
            if MODEL_RATE_MEMBER not in out_of_spec or type(count) is not int:
                raise ValueError("this version doesn't cap model calls; edit it to add a cap")
            # A count that is a lower bound (`count_at_least`) is rounded up
            # all the same: a later burst past the new cap is a new hit.
            raised = -(-count // MODEL_RATE_STEP) * MODEL_RATE_STEP
            if raised > MODEL_RATE_MAX:
                raise ValueError(f"a version allows at most {MODEL_RATE_MAX} model calls a minute; "
                                 "acknowledge this row instead")
            out_of_spec[MODEL_RATE_MEMBER] = max(out_of_spec[MODEL_RATE_MEMBER], raised)
            return updated
        if detail.get("kind") == SESSION_RATE:
            count = detail.get("count")
            if SESSION_RATE_MEMBER not in out_of_spec or type(count) is not int:
                raise ValueError("this version doesn't cap a session's calls; edit it to add a cap")
            raised = -(-count // MODEL_RATE_STEP) * MODEL_RATE_STEP
            if raised > MODEL_RATE_MAX:
                raise ValueError(f"a version allows a session at most {MODEL_RATE_MAX} calls a minute; "
                                 "acknowledge this row instead")
            out_of_spec[SESSION_RATE_MEMBER] = max(out_of_spec[SESSION_RATE_MEMBER], raised)
            return updated
        if detail.get("kind") == SECOND_ACCOUNT:
            # The operation may reach more than one account: its parameter
            # is no longer read as an account there.
            entries = [entry for entry in out_of_spec.get(ACCOUNT_MEMBER, ()) if entry != detail.get("entry")]
            if entries:
                out_of_spec[ACCOUNT_MEMBER] = entries
            else:
                out_of_spec.pop(ACCOUNT_MEMBER, None)
            return updated
        if detail.get("kind") == MISSING_CREDENTIAL:
            entry = _operation_entry(str(detail.get("host")), detail)
            if entry not in out_of_spec.get(CREDENTIAL_MEMBER, ()):
                out_of_spec[CREDENTIAL_MEMBER] = sorted([*out_of_spec.get(CREDENTIAL_MEMBER, ()), entry])
            return updated
        if detail.get("kind") == STATEMENT_WRITE:
            # The agent may write through this field: it leaves the list.
            entries = [entry for entry in out_of_spec.get(STATEMENT_MEMBER, ()) if entry != detail.get("entry")]
            if entries:
                out_of_spec[STATEMENT_MEMBER] = entries
            else:
                out_of_spec.pop(STATEMENT_MEMBER, None)
            return updated
        if detail.get("kind") in SPEC_ROW_KINDS:
            # Exactly this operation or field, as the row keys it: the path
            # is the agent's own, so it is matched literally, never as a glob.
            if item not in out_of_spec.get("allowed_operations", ()):
                out_of_spec["allowed_operations"] = sorted([*out_of_spec.get("allowed_operations", ()), item])
            return updated
        _refuse_wildcard_host(item)
        if not host_allowed(item, out_of_spec["allowed_hosts"]):
            out_of_spec["allowed_hosts"] = sorted([*out_of_spec["allowed_hosts"], item])
        return updated
    if rule == DATA_ACTIONS:
        if DATA_ACTIONS not in updated:
            raise ValueError("this version has no data_actions rule")
        if detail.get("kind") == STATEMENT_WRITE:
            # The agent may write through this argument: it leaves the list.
            listed = updated[DATA_ACTIONS].pop(STATEMENT_MEMBER, [])
            entries = [entry for entry in listed if not _argument_listed(_argument_entry(detail), [entry])]
            if entries:
                updated[DATA_ACTIONS][STATEMENT_MEMBER] = entries
            return updated
        tool, action = detail.get("tool"), detail.get("action")
        if not isinstance(tool, str) or action not in (*DATA_ACTION_KINDS, *DATA_ACTION_PSEUDO):
            raise ValueError("this data-action row can't be read back into a tool and action")
        if "*" in tool:
            # The name is the agent's own; as an entry it would be a glob.
            raise ValueError("a tool name with * can only be allowed by an edit")
        if action == "unreadable" and not detail.get("endpoint"):
            # Calls past the cap name no endpoint: allowing them would allow
            # them everywhere.
            raise ValueError("calls past the cap name no endpoint; acknowledge them instead")
        allowed = updated[DATA_ACTIONS]["allowed"]
        # Exactly this tool and action: an entry for the same literal tool
        # gains the action; a glob entry is the user's to edit.
        for entry in allowed:
            if entry["tool"] == tool:
                if action not in entry["actions"]:
                    entry["actions"] = [
                        a for a in (*DATA_ACTION_KINDS, *DATA_ACTION_PSEUDO)
                        if a in {*entry["actions"], action}
                    ]
                return updated
        allowed.append({"tool": tool, "actions": [action]})
        return updated
    if rule == EGRESS:
        # The row is the agent not being contained; "allowing" it would be
        # dropping the requirement, which is an edit, not one click.
        raise ValueError("an uncontained agent can't be allowed; edit the version to stop requiring containment")
    raise ValueError(f"unknown rule {rule!r}")


# ------------------------------------------------------------------- time


def _instant(value: datetime | str | None) -> datetime | None:
    """An aware datetime from one, or from an RFC 3339 string; else None."""
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else None
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _required_instant(value: datetime | str, where: str) -> datetime:
    parsed = _instant(value)
    if parsed is None:
        raise ValueError(f"{where}: must be a timezone-aware date-time")
    return parsed


# Last, as a module reference: `raildash.openshell_policy` reads this module.
from . import openshell_policy as _osp  # noqa: E402
